#pragma once

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <iostream>
#include <vector>
#include <string>
#include <metahost.h>
#include <mscoree.h>
#include <shellapi.h>

#pragma comment(lib, "Crypt32.lib")
#pragma comment(lib, "mscoree.lib")
#pragma comment(lib, "Shell32.lib")

#import "mscorlib.tlb" raw_interfaces_only rename("ReportEvent", "CorReportEvent") rename("or", "CorOr")

namespace Frunner {

    typedef struct _UNICODE_STRING {
        USHORT Length;
        USHORT MaximumLength;
        PWSTR  Buffer;
    } UNICODE_STRING, * PUNICODE_STRING;

    typedef struct _RTL_USER_PROCESS_PARAMETERS {
        BYTE Reserved1[16];
        PVOID Reserved2[10];
        UNICODE_STRING ImagePathName;
        UNICODE_STRING CommandLine;
    } RTL_USER_PROCESS_PARAMETERS, * PRTL_USER_PROCESS_PARAMETERS;

    typedef struct _PEB {
        BYTE Reserved1[2];
        BYTE BeingDebugged;
        BYTE Reserved2[1];
        PVOID Reserved3[2];
        PVOID Ldr;
        PRTL_USER_PROCESS_PARAMETERS ProcessParameters;
    } PEB, * PPEB;

    struct THREAD_EXEC_CONTEXT {
        uintptr_t entryPoint;
        PVOID imageBase;
        IMAGE_TLS_DIRECTORY64 tlsDir;
        bool hasTls;
        DWORD tlsIndex;
    };

    namespace Detail {

        inline std::vector<BYTE> DecodeBase64(const std::string& input) {
            DWORD outLen = 0;
            CryptStringToBinaryA(input.c_str(), 0, CRYPT_STRING_BASE64, NULL, &outLen, NULL, NULL);
            std::vector<BYTE> data(outLen);
            CryptStringToBinaryA(input.c_str(), 0, CRYPT_STRING_BASE64, data.data(), &outLen, NULL, NULL);
            return data;
        }

        inline std::wstring ToWString(const std::string& str) {
            if (str.empty()) return L"";
            int sizeNeeded = MultiByteToWideChar(CP_UTF8, 0, str.c_str(), (int)str.size(), NULL, 0);
            std::wstring wstr(sizeNeeded, 0);
            MultiByteToWideChar(CP_UTF8, 0, str.c_str(), (int)str.size(), &wstr[0], sizeNeeded);
            return wstr;
        }

        inline void PatchCommandLine(const std::wstring& newCmd, bool verbose) {
            PPEB peb = (PPEB)__readgsqword(0x60);
            if (!peb || !peb->ProcessParameters) return;

            PRTL_USER_PROCESS_PARAMETERS params = peb->ProcessParameters;
            USHORT newLen = (USHORT)(newCmd.length() * sizeof(wchar_t));
            USHORT maxLen = newLen + sizeof(wchar_t);

            PWSTR sysCmd = GetCommandLineW();
            if (sysCmd) {
                DWORD oldProtect = 0;
                if (VirtualProtect(sysCmd, maxLen, PAGE_READWRITE, &oldProtect)) {
                    wcsncpy_s(sysCmd, newCmd.length() + 1, newCmd.c_str(), newCmd.length());
                    VirtualProtect(sysCmd, maxLen, oldProtect, &oldProtect);
                    if (verbose) std::cout << "[+] In-place GetCommandLineW buffer patched" << std::endl;
                }
            }

            if (params->CommandLine.MaximumLength < maxLen) {
                PWSTR newBuffer = (PWSTR)VirtualAlloc(NULL, maxLen, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (newBuffer) {
                    memcpy(newBuffer, newCmd.c_str(), newLen);
                    newBuffer[newCmd.length()] = L'\0';
                    params->CommandLine.Buffer = newBuffer;
                    params->CommandLine.Length = newLen;
                    params->CommandLine.MaximumLength = maxLen;
                    if (verbose) std::cout << "[+] PEB CommandLine reallocated" << std::endl;
                    return;
                }
            }

            memcpy(params->CommandLine.Buffer, newCmd.c_str(), newLen);
            params->CommandLine.Buffer[newCmd.length()] = L'\0';
            params->CommandLine.Length = newLen;
            if (verbose) std::cout << "[+] PEB CommandLine updated" << std::endl;
        }

        inline DWORD GetSectionProtection(DWORD characteristics) {
            DWORD protection = PAGE_NOACCESS;
            if (characteristics & IMAGE_SCN_MEM_EXECUTE) {
                if (characteristics & IMAGE_SCN_MEM_WRITE) protection = PAGE_EXECUTE_READWRITE;
                else if (characteristics & IMAGE_SCN_MEM_READ) protection = PAGE_EXECUTE_READ;
                else protection = PAGE_EXECUTE;
            }
            else {
                if (characteristics & IMAGE_SCN_MEM_WRITE) protection = PAGE_READWRITE;
                else if (characteristics & IMAGE_SCN_MEM_READ) protection = PAGE_READONLY;
            }
            return protection;
        }

        inline void ExecuteTlsCallbackSafe(PIMAGE_TLS_CALLBACK callback, PVOID imageBase) {
            __try {
                callback(imageBase, DLL_PROCESS_ATTACH, NULL);
            }
            __except (EXCEPTION_EXECUTE_HANDLER) {}
        }

        inline DWORD WINAPI PayloadThreadProc(LPVOID lpParam) {
            THREAD_EXEC_CONTEXT* ctx = reinterpret_cast<THREAD_EXEC_CONTEXT*>(lpParam);

            if (ctx->hasTls) {
                SIZE_T rawDataSize = ctx->tlsDir.EndAddressOfRawData - ctx->tlsDir.StartAddressOfRawData;
                SIZE_T totalSize = rawDataSize + ctx->tlsDir.SizeOfZeroFill;

                PVOID tlsData = LocalAlloc(LPTR, totalSize > 0 ? totalSize : sizeof(PVOID));
                if (tlsData && rawDataSize > 0) {
                    memcpy(tlsData, reinterpret_cast<void*>(ctx->tlsDir.StartAddressOfRawData), rawDataSize);
                }

                DWORD neededSlots = ctx->tlsIndex + 1;
                PVOID* existingTlsArray = reinterpret_cast<PVOID*>(__readgsqword(0x58));
                PVOID* newTlsArray = reinterpret_cast<PVOID*>(LocalAlloc(LPTR, (neededSlots + 16) * sizeof(PVOID)));

                if (newTlsArray) {
                    if (existingTlsArray) {
                        memcpy(newTlsArray, existingTlsArray, sizeof(PVOID) * ctx->tlsIndex);
                    }
                    newTlsArray[ctx->tlsIndex] = tlsData;
                    __writegsqword(0x58, reinterpret_cast<DWORD64>(newTlsArray));
                }

                if (ctx->tlsDir.AddressOfCallBacks) {
                    auto callback = reinterpret_cast<PIMAGE_TLS_CALLBACK*>(ctx->tlsDir.AddressOfCallBacks);
                    while (*callback) {
                        ExecuteTlsCallbackSafe(*callback, ctx->imageBase);
                        ++callback;
                    }
                }
            }

            typedef DWORD(WINAPI* PENTRY)();
            PENTRY entry = reinterpret_cast<PENTRY>(ctx->entryPoint);
            return entry();
        }

        inline bool RunManagedFramework(const std::vector<BYTE>& peData, const std::string& args, bool verbose) {
            if (verbose) std::cout << "[*] Executing as .NET Framework Assembly..." << std::endl;

            HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
            ICLRMetaHost* pMetaHost = NULL;
            ICLRRuntimeInfo* pRuntimeInfo = NULL;
            ICorRuntimeHost* pCorRuntimeHost = NULL;
            IUnknown* pAppDomainThunk = NULL;
            mscorlib::_AppDomain* pDefaultAppDomain = NULL;
            mscorlib::_Assembly* pAssembly = NULL;
            mscorlib::_MethodInfo* pEntryPoint = NULL;

            hr = CLRCreateInstance(CLSID_CLRMetaHost, IID_ICLRMetaHost, (LPVOID*)&pMetaHost);
            if (FAILED(hr)) {
                if (verbose) std::cerr << "[-] CLRCreateInstance failed" << std::endl;
                return false;
            }

            hr = pMetaHost->GetRuntime(L"v4.0.30319", IID_ICLRRuntimeInfo, (LPVOID*)&pRuntimeInfo);
            if (FAILED(hr)) {
                if (verbose) std::cerr << "[-] .NET Framework v4.0.30319 runtime not available" << std::endl;
                pMetaHost->Release();
                return false;
            }

            hr = pRuntimeInfo->GetInterface(CLSID_CorRuntimeHost, IID_ICorRuntimeHost, (LPVOID*)&pCorRuntimeHost);
            if (FAILED(hr)) {
                if (verbose) std::cerr << "[-] GetInterface CorRuntimeHost failed" << std::endl;
                pRuntimeInfo->Release();
                pMetaHost->Release();
                return false;
            }

            hr = pCorRuntimeHost->Start();
            if (FAILED(hr)) {
                if (verbose) std::cerr << "[-] CLR Start failed" << std::endl;
                pCorRuntimeHost->Release();
                pRuntimeInfo->Release();
                pMetaHost->Release();
                return false;
            }

            hr = pCorRuntimeHost->GetDefaultDomain(&pAppDomainThunk);
            if (FAILED(hr)) {
                if (verbose) std::cerr << "[-] GetDefaultDomain failed" << std::endl;
                pCorRuntimeHost->Release();
                pRuntimeInfo->Release();
                pMetaHost->Release();
                return false;
            }

            hr = pAppDomainThunk->QueryInterface(__uuidof(mscorlib::_AppDomain), (LPVOID*)&pDefaultAppDomain);
            if (FAILED(hr)) {
                if (verbose) std::cerr << "[-] QueryInterface _AppDomain failed" << std::endl;
                pAppDomainThunk->Release();
                pCorRuntimeHost->Release();
                pRuntimeInfo->Release();
                pMetaHost->Release();
                return false;
            }

            SAFEARRAYBOUND rgsabound[1] = { { (ULONG)peData.size(), 0 } };
            SAFEARRAY* pSafeArray = SafeArrayCreate(VT_UI1, 1, rgsabound);

            void* pArrayData = NULL;
            SafeArrayAccessData(pSafeArray, &pArrayData);
            memcpy(pArrayData, peData.data(), peData.size());
            SafeArrayUnaccessData(pSafeArray);

            hr = pDefaultAppDomain->Load_3(pSafeArray, &pAssembly);
            SafeArrayDestroy(pSafeArray);

            if (FAILED(hr) || !pAssembly) {
                if (verbose) std::cerr << "[-] AppDomain Load_3 failed" << std::endl;
                pDefaultAppDomain->Release();
                pAppDomainThunk->Release();
                pCorRuntimeHost->Release();
                pRuntimeInfo->Release();
                pMetaHost->Release();
                return false;
            }

            hr = pAssembly->get_EntryPoint(&pEntryPoint);
            if (FAILED(hr) || !pEntryPoint) {
                if (verbose) std::cerr << "[-] EntryPoint not found in .NET Assembly" << std::endl;
                pAssembly->Release();
                pDefaultAppDomain->Release();
                pAppDomainThunk->Release();
                pCorRuntimeHost->Release();
                pRuntimeInfo->Release();
                pMetaHost->Release();
                return false;
            }

            VARIANT vtTarget; vtTarget.vt = VT_NULL;
            VARIANT vtRet; VariantInit(&vtRet);

            std::wstring wArgs = ToWString(args);
            int numArgs = 0;
            LPWSTR* argList = CommandLineToArgvW((L"payload.exe " + wArgs).c_str(), &numArgs);

            int managedArgCount = (numArgs > 1) ? (numArgs - 1) : 0;
            SAFEARRAYBOUND strBound[1] = { (ULONG)managedArgCount, 0 };
            SAFEARRAY* pStrArray = SafeArrayCreate(VT_BSTR, 1, strBound);

            for (int i = 1; i < numArgs; ++i) {
                LONG idx = i - 1;
                BSTR bstrArg = SysAllocString(argList[i]);
                SafeArrayPutElement(pStrArray, &idx, bstrArg);
                SysFreeString(bstrArg);
            }
            if (argList) LocalFree(argList);

            VARIANT vtParams;
            VariantInit(&vtParams);
            vtParams.vt = VT_ARRAY | VT_BSTR;
            vtParams.parray = pStrArray;

            SAFEARRAY* pMethodArgs = SafeArrayCreateVector(VT_VARIANT, 0, 1);
            LONG paramIdx = 0;
            SafeArrayPutElement(pMethodArgs, &paramIdx, &vtParams);

            if (verbose) std::cout << "[+] Invoking .NET EntryPoint with args: " << args << std::endl;
            hr = pEntryPoint->Invoke_3(vtTarget, pMethodArgs, &vtRet);

            SafeArrayDestroy(pMethodArgs);
            VariantClear(&vtParams);
            pEntryPoint->Release();
            pAssembly->Release();
            pDefaultAppDomain->Release();
            pAppDomainThunk->Release();
            pCorRuntimeHost->Release();
            pRuntimeInfo->Release();
            pMetaHost->Release();
            CoUninitialize();

            return SUCCEEDED(hr);
        }

        inline bool RunNative(const std::vector<BYTE>& peData, const IMAGE_NT_HEADERS64* ntHeaders, const std::string& args, bool verbose) {
            if (verbose) std::cout << "[*] Executing as Native x64 (C++ / Rust / Go)" << std::endl;

            BYTE* imageBase = reinterpret_cast<BYTE*>(VirtualAlloc(NULL, ntHeaders->OptionalHeader.SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
            if (!imageBase) {
                if (verbose) std::cerr << "[-] VirtualAlloc failed" << std::endl;
                return false;
            }

            if (verbose) std::cout << "[+] Allocated base: 0x" << std::hex << (uintptr_t)imageBase << std::dec << std::endl;

            memcpy(imageBase, peData.data(), ntHeaders->OptionalHeader.SizeOfHeaders);

            auto sectionHeader = IMAGE_FIRST_SECTION(ntHeaders);
            for (WORD i = 0; i < ntHeaders->FileHeader.NumberOfSections; ++i, ++sectionHeader) {
                if (sectionHeader->SizeOfRawData == 0) continue;
                memcpy(imageBase + sectionHeader->VirtualAddress, peData.data() + sectionHeader->PointerToRawData, sectionHeader->SizeOfRawData);
            }
            if (verbose) std::cout << "[+] Mapped " << ntHeaders->FileHeader.NumberOfSections << " sections" << std::endl;

            uintptr_t delta = (uintptr_t)imageBase - ntHeaders->OptionalHeader.ImageBase;
            if (delta != 0) {
                auto relocDir = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
                if (relocDir.Size > 0) {
                    auto reloc = reinterpret_cast<IMAGE_BASE_RELOCATION*>(imageBase + relocDir.VirtualAddress);
                    while (reloc->VirtualAddress > 0) {
                        DWORD count = (reloc->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
                        WORD* list = reinterpret_cast<WORD*>(reloc + 1);
                        for (DWORD i = 0; i < count; ++i) {
                            if ((list[i] >> 12) == IMAGE_REL_BASED_DIR64) {
                                *reinterpret_cast<uintptr_t*>(imageBase + reloc->VirtualAddress + (list[i] & 0x0FFF)) += delta;
                            }
                        }
                        reloc = reinterpret_cast<IMAGE_BASE_RELOCATION*>(reinterpret_cast<BYTE*>(reloc) + reloc->SizeOfBlock);
                    }
                    if (verbose) std::cout << "[+] Base relocations applied (Delta: 0x" << std::hex << delta << std::dec << ")" << std::endl;
                }
            }

            auto importDir = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
            if (importDir.Size > 0) {
                auto importDesc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(imageBase + importDir.VirtualAddress);
                while (importDesc->Name != 0) {
                    const char* modName = reinterpret_cast<const char*>(imageBase + importDesc->Name);
                    HMODULE hMod = LoadLibraryA(modName);
                    if (!hMod) {
                        if (verbose) std::cerr << "[-] Failed to load library: " << modName << std::endl;
                        VirtualFree(imageBase, 0, MEM_RELEASE);
                        return false;
                    }

                    auto origFirstThunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(imageBase + (importDesc->OriginalFirstThunk ? importDesc->OriginalFirstThunk : importDesc->FirstThunk));
                    auto firstThunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(imageBase + importDesc->FirstThunk);

                    while (origFirstThunk->u1.AddressOfData != 0) {
                        if (IMAGE_SNAP_BY_ORDINAL64(origFirstThunk->u1.Ordinal)) {
                            firstThunk->u1.Function = (ULONGLONG)GetProcAddress(hMod, (LPCSTR)IMAGE_ORDINAL64(origFirstThunk->u1.Ordinal));
                        }
                        else {
                            auto importByName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(imageBase + origFirstThunk->u1.AddressOfData);
                            firstThunk->u1.Function = (ULONGLONG)GetProcAddress(hMod, importByName->Name);
                        }

                        if (!firstThunk->u1.Function) {
                            if (verbose) std::cerr << "[-] Failed to resolve import" << std::endl;
                            VirtualFree(imageBase, 0, MEM_RELEASE);
                            return false;
                        }
                        ++origFirstThunk;
                        ++firstThunk;
                    }
                    ++importDesc;
                }
                if (verbose) std::cout << "[+] Imports resolved" << std::endl;
            }

            auto exceptionDir = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
            if (exceptionDir.Size > 0) {
                auto funcTable = reinterpret_cast<PRUNTIME_FUNCTION>(imageBase + exceptionDir.VirtualAddress);
                DWORD entryCount = exceptionDir.Size / sizeof(RUNTIME_FUNCTION);
                if (RtlAddFunctionTable(funcTable, entryCount, (DWORD64)imageBase)) {
                    if (verbose) std::cout << "[+] SEH / Exception table registered (Entries: " << entryCount << ")" << std::endl;
                }
            }

            sectionHeader = IMAGE_FIRST_SECTION(ntHeaders);
            for (WORD i = 0; i < ntHeaders->FileHeader.NumberOfSections; ++i, ++sectionHeader) {
                if (sectionHeader->SizeOfRawData == 0) continue;
                DWORD oldProtect = 0;
                VirtualProtect(imageBase + sectionHeader->VirtualAddress, sectionHeader->SizeOfRawData, GetSectionProtection(sectionHeader->Characteristics), &oldProtect);
            }
            if (verbose) std::cout << "[+] Section memory protections configured" << std::endl;

            THREAD_EXEC_CONTEXT* threadCtx = new THREAD_EXEC_CONTEXT();
            threadCtx->imageBase = imageBase;
            threadCtx->entryPoint = (uintptr_t)imageBase + ntHeaders->OptionalHeader.AddressOfEntryPoint;
            threadCtx->hasTls = false;
            threadCtx->tlsIndex = 0;

            auto tlsDir = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
            if (tlsDir.Size > 0) {
                auto tls = reinterpret_cast<IMAGE_TLS_DIRECTORY64*>(imageBase + tlsDir.VirtualAddress);
                threadCtx->tlsDir = *tls;
                threadCtx->hasTls = true;

                DWORD tlsIndex = 1;
                threadCtx->tlsIndex = tlsIndex;

                if (tls->AddressOfIndex) {
                    *reinterpret_cast<DWORD*>(tls->AddressOfIndex) = tlsIndex;
                }
                if (verbose) std::cout << "[+] TLS directory handled" << std::endl;
            }

            std::wstring fullCmd = L"payload.exe";
            if (!args.empty()) fullCmd += L" " + ToWString(args);
            PatchCommandLine(fullCmd, verbose);

            if (verbose) std::cout << "[+] Executing EntryPoint: 0x" << std::hex << threadCtx->entryPoint << std::dec << std::endl;

            HANDLE hThread = CreateThread(NULL, 0, PayloadThreadProc, threadCtx, 0, NULL);
            if (!hThread) {
                if (verbose) std::cerr << "[-] CreateThread failed" << std::endl;
                delete threadCtx;
                VirtualFree(imageBase, 0, MEM_RELEASE);
                return false;
            }

            WaitForSingleObject(hThread, INFINITE);
            CloseHandle(hThread);
            delete threadCtx;

            return true;
        }
    }

    inline bool Execute(const std::vector<BYTE>& payload, const std::string& args = "", bool verbose = false) {
        if (payload.empty()) {
            if (verbose) std::cerr << "[-] Payload is empty 🥀" << std::endl;
            return false;
        }

        auto dosHeader = reinterpret_cast<const IMAGE_DOS_HEADER*>(payload.data());
        if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
            if (verbose) std::cerr << "[-] Invalid DOS signature" << std::endl;
            return false;
        }

        auto ntHeaders = reinterpret_cast<const IMAGE_NT_HEADERS64*>(payload.data() + dosHeader->e_lfanew);
        if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) {
            if (verbose) std::cerr << "[-] Invalid NT signature" << std::endl;
            return false;
        }

        auto comDescriptor = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR];
        if (comDescriptor.Size > 0) {
            if (!Detail::RunManagedFramework(payload, args, verbose)) {
                if (verbose) std::cerr << "[-] Execution via .NET Framework failed. Note: Modern .NET (Core/5+) is unsupported." << std::endl;
                return false;
            }
            return true;
        }
        else {
            if (ntHeaders->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
                if (verbose) std::cerr << "[-] Native loader requires an x64 binary" << std::endl;
                return false;
            }
            return Detail::RunNative(payload, ntHeaders, args, verbose);
        }
    }

    inline bool ExecuteBase64(const std::string& base64Payload, const std::string& args = "", bool verbose = false) {
        std::vector<BYTE> payload = Detail::DecodeBase64(base64Payload);
        return Execute(payload, args, verbose);
    }
}
