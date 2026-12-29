// XWALL native launcher - protected outer envelope.
// The engine is stored only as an AES-256-GCM authenticated, masked-key resource.
// At runtime the envelope decrypts an inner engine to a private temporary file,
// starts it with the host-path marker, and removes the temporary file promptly.
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <bcrypt.h>
#include <vector>
#include <string>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <cwchar>
#pragma comment(lib,"bcrypt.lib")

#ifndef XW_VER_FV
#define XW_VER_FV 5.5.26.1218
#endif

#include "key_material.inc"

namespace {
constexpr DWORD kResourceType=610;
constexpr DWORD kResourceId=501;
constexpr wchar_t kStagePrefix[]=L"xwmg_";
constexpr wchar_t kStageSuffix[]=L".tmp.exe";
constexpr char kAadHex[]="584e41544956452d454e56454c4f50452d4d53333139303033"; // XNATIVE-ENVELOPE-MS319003 (hex bytes)

int say(const wchar_t* message){
    DWORD written=0; HANDLE h=GetStdHandle(STD_ERROR_HANDLE);
    if(h && h!=INVALID_HANDLE_VALUE){
        int len=WideCharToMultiByte(CP_UTF8,0,message,-1,nullptr,0,nullptr,nullptr);
        if(len>1){std::string line(static_cast<size_t>(len),'\0');WideCharToMultiByte(CP_UTF8,0,message,-1,line.data(),len,nullptr,nullptr);WriteFile(h,line.data(),static_cast<DWORD>(len-1),&written,nullptr);WriteFile(h,"\r\n",2,&written,nullptr);}
    }
    return 2;
}

bool ntok(NTSTATUS s){return s>=0;}

void wipe(void* p,size_t n){if(p&&n)SecureZeroMemory(p,n);}

std::wstring hostPath(){
    std::vector<wchar_t> b(32768,0);
    DWORD n=GetModuleFileNameW(nullptr,b.data(),static_cast<DWORD>(b.size()));
    if(!n||n>=b.size())return L"";
    return std::wstring(b.data(),n);
}

std::wstring parentDir(const std::wstring& p){
    size_t k=p.find_last_of(L"\\/");
    return k==std::wstring::npos?L".":p.substr(0,k);
}

bool makeAad(std::vector<unsigned char>& aad){
    const size_t n=(sizeof(kAadHex)-1)/2;
    aad.resize(n);
    for(size_t i=0;i<n;i++){
        auto nibble=[](char c)->int{if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;if(c>='A'&&c<='F')return c-'A'+10;return -1;};
        int hi=nibble(kAadHex[2*i]),lo=nibble(kAadHex[2*i+1]);if(hi<0||lo<0)return false;
        aad[i]=static_cast<unsigned char>((hi<<4)|lo);
    }
    return true;
}

bool deriveMask(unsigned char out[32]){
    for(size_t i=0;i<32;i++)out[i]=static_cast<unsigned char>(kEnvelopeShareA[i]^kEnvelopeShareB[i]);
    return true;
}

bool unseal(const unsigned char* sealed,size_t sealedSize,std::vector<unsigned char>& plain){
    struct Hdr{unsigned char magic[4];uint32_t format;uint32_t count;uint32_t reserved;unsigned char nonce[12];unsigned char tag[16];};
    if(sealedSize<sizeof(Hdr))return false;
    Hdr h{};std::memcpy(&h,sealed,sizeof(Hdr));
    if(std::memcmp(h.magic,"XGP2",4)!=0||h.format!=1||h.reserved!=0||h.count==0||h.count!=sealedSize-sizeof(Hdr))return false;
    std::vector<unsigned char> key(32);deriveMask(key.data());
    std::vector<unsigned char> aad;if(!makeAad(aad)){wipe(key.data(),key.size());return false;}
    BCRYPT_ALG_HANDLE alg=nullptr;BCRYPT_KEY_HANDLE kh=nullptr;bool ok=false;plain.assign(h.count,0);
    if(ntok(BCryptOpenAlgorithmProvider(&alg,BCRYPT_AES_ALGORITHM,MS_PRIMITIVE_PROVIDER,0))&&
       ntok(BCryptSetProperty(alg,BCRYPT_CHAINING_MODE,reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),sizeof(BCRYPT_CHAIN_MODE_GCM),0))&&
       ntok(BCryptGenerateSymmetricKey(alg,&kh,nullptr,0,key.data(),static_cast<ULONG>(key.size()),0))){
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;BCRYPT_INIT_AUTH_MODE_INFO(ai);
        ai.pbNonce=h.nonce;ai.cbNonce=sizeof(h.nonce);ai.pbAuthData=aad.data();ai.cbAuthData=static_cast<ULONG>(aad.size());ai.pbTag=h.tag;ai.cbTag=sizeof(h.tag);
        ULONG done=0;NTSTATUS st=BCryptDecrypt(kh,const_cast<PUCHAR>(sealed+sizeof(Hdr)),h.count,&ai,nullptr,0,plain.data(),h.count,&done,0);
        ok=ntok(st)&&done==h.count&&plain[0]=='M'&&plain[1]=='Z';
    }
    if(kh)BCryptDestroyKey(kh);if(alg)BCryptCloseAlgorithmProvider(alg,0);
    wipe(key.data(),key.size());
    if(!ok)wipe(plain.data(),plain.size());
    return ok;
}

bool pickStage(std::wstring& path){
    wchar_t td[32768]{};DWORD n=GetTempPathW(32768,td);if(!n||n>=32768)return false;
    unsigned char random[16]{};if(!ntok(BCryptGenRandom(nullptr,random,sizeof(random),BCRYPT_USE_SYSTEM_PREFERRED_RNG)))return false;
    const wchar_t* hex=L"0123456789abcdef";std::wstring tag;tag.reserve(32);for(unsigned char c:random){tag.push_back(hex[c>>4]);tag.push_back(hex[c&15]);}
    path=std::wstring(td,n)+kStagePrefix+std::to_wstring(GetCurrentProcessId())+L"_"+tag+kStageSuffix;
    return path.size()<32700;
}

bool writeStage(const std::wstring& path,const std::vector<unsigned char>& plain,DWORD& error){
    HANDLE h=CreateFileW(path.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_TEMPORARY|FILE_ATTRIBUTE_HIDDEN|FILE_FLAG_WRITE_THROUGH,nullptr);
    if(h==INVALID_HANDLE_VALUE){error=GetLastError();return false;}
    bool ok=true;size_t at=0;while(at<plain.size()){DWORD part=static_cast<DWORD>(plain.size()-at>1u<<20?1u<<20:plain.size()-at),done=0;if(!WriteFile(h,plain.data()+at,part,&done,nullptr)||done==0){ok=false;error=GetLastError();break;}at+=done;}
    if(ok&&!FlushFileBuffers(h)){ok=false;error=GetLastError();}
    CloseHandle(h);if(!ok){DeleteFileW(path.c_str());error=error?error:ERROR_WRITE_FAULT;}return ok;
}

bool validStream(HANDLE h){if(!h||h==INVALID_HANDLE_VALUE)return false;SetLastError(ERROR_SUCCESS);DWORD t=GetFileType(h);return t!=FILE_TYPE_UNKNOWN||GetLastError()==ERROR_SUCCESS;}

// Final launcher is a Windows GUI subsystem executable (no console on double-click).
// If it was deliberately invoked from a terminal, borrow that parent console only,
// so diagnostic subcommands and redirected output still work without creating a window.
void adoptExistingTerminalIfAny(){
    HANDLE out=GetStdHandle(STD_OUTPUT_HANDLE),err=GetStdHandle(STD_ERROR_HANDLE);
    if(validStream(out)&&validStream(err))return;
    if(!AttachConsole(ATTACH_PARENT_PROCESS))return;
    SECURITY_ATTRIBUTES sa{};sa.nLength=sizeof(sa);sa.bInheritHandle=TRUE;
    HANDLE conout=CreateFileW(L"CONOUT$",GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,OPEN_EXISTING,0,nullptr);
    if(conout!=INVALID_HANDLE_VALUE){
        if(!validStream(out))SetStdHandle(STD_OUTPUT_HANDLE,conout);
        if(!validStream(err))SetStdHandle(STD_ERROR_HANDLE,conout);
    }
    if(!validStream(GetStdHandle(STD_INPUT_HANDLE))){
        HANDLE conin=CreateFileW(L"CONIN$",GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,OPEN_EXISTING,0,nullptr);
        if(conin!=INVALID_HANDLE_VALUE)SetStdHandle(STD_INPUT_HANDLE,conin);
    }
}

void inheritStd(STARTUPINFOW& si,HANDLE duplicates[3]){
    const DWORD ids[3]={STD_INPUT_HANDLE,STD_OUTPUT_HANDLE,STD_ERROR_HANDLE};
    HANDLE* slots[3]={&si.hStdInput,&si.hStdOutput,&si.hStdError};
    SECURITY_ATTRIBUTES sa{};sa.nLength=sizeof(sa);sa.bInheritHandle=TRUE;
    for(int i=0;i<3;i++){
        HANDLE original=GetStdHandle(ids[i]);HANDLE chosen=nullptr;
        if(validStream(original)){
            HANDLE duplicate=nullptr;if(DuplicateHandle(GetCurrentProcess(),original,GetCurrentProcess(),&duplicate,0,TRUE,DUPLICATE_SAME_ACCESS)){chosen=duplicate;duplicates[i]=duplicate;}
        }
        if(!chosen){
            // For Explorer/double-click launches there is no terminal. Give the inner
            // engine a silent NUL stream so CreateProcess never allocates a console.
            HANDLE harmless=CreateFileW(L"NUL",i==0?GENERIC_READ:GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,OPEN_EXISTING,0,nullptr);
            if(harmless!=INVALID_HANDLE_VALUE){chosen=harmless;duplicates[i]=harmless;}
        }
        *slots[i]=chosen;
    }
    si.dwFlags|=STARTF_USESTDHANDLES;
}

std::vector<wchar_t> childCommand(const std::wstring& program){
    const wchar_t* raw=GetCommandLineW();const wchar_t* p=raw;
    if(*p==L'"'){p++;while(*p&&*p!=L'"')p++;if(*p==L'"')p++;}else{while(*p&&*p!=L' '&&*p!=L'\t')p++;}
    std::wstring c=L"\""+program+L"\""+p;
    std::vector<wchar_t> mutableCommand(c.begin(),c.end());mutableCommand.push_back(0);return mutableCommand;
}

int launchProtected(){
    std::wstring self=hostPath();if(self.empty())return say(L"XWALL loader: executable path unavailable");
    HRSRC res=FindResourceW(nullptr,MAKEINTRESOURCEW(kResourceId),MAKEINTRESOURCEW(kResourceType));
    if(!res)return say(L"XWALL loader: protected image resource missing");
    DWORD sz=SizeofResource(nullptr,res);if(sz<44)return say(L"XWALL loader: protected image truncated");
    HGLOBAL loaded=LoadResource(nullptr,res);if(!loaded)return say(L"XWALL loader: protected image cannot be read");
    const unsigned char* data=static_cast<const unsigned char*>(LockResource(loaded));if(!data)return say(L"XWALL loader: protected image cannot be locked");
    std::vector<unsigned char> plain;if(!unseal(data,sz,plain))return say(L"XWALL loader: authentication failed (integrity checksum mismatch)");
    std::vector<unsigned char> sealedCopy;sealedCopy.clear(); // ciphertext stays only in the PE resource
    std::wstring stage;if(!pickStage(stage)){wipe(plain.data(),plain.size());return say(L"XWALL loader: cannot allocate a temporary staging path");}
    DWORD werr=0;if(!writeStage(stage,plain,werr)){wipe(plain.data(),plain.size());wchar_t msg[160];swprintf_s(msg,L"XWALL loader: staging failed (winerror=%lu)",werr);return say(msg);}
    wipe(plain.data(),plain.size());plain.clear();
    // The inner engine uses the outer file's path for adjacent license discovery and firewall bindings.
    if(!SetEnvironmentVariableW(L"XWALL_PACKED_HOST_V1",self.c_str())){DeleteFileW(stage.c_str());return say(L"XWALL loader: cannot bind executable identity");}
    std::vector<wchar_t> cmd=childCommand(stage);
    STARTUPINFOW si{};si.cb=sizeof(si);HANDLE duplicates[3]={nullptr,nullptr,nullptr};inheritStd(si,duplicates);
    std::wstring cwd=parentDir(self);PROCESS_INFORMATION pi{};
    BOOL created=CreateProcessW(stage.c_str(),cmd.data(),nullptr,nullptr,TRUE,CREATE_UNICODE_ENVIRONMENT|CREATE_NO_WINDOW,nullptr,cwd.c_str(),&si,&pi);
    DWORD spawnError=GetLastError();for(HANDLE h:duplicates)if(h)CloseHandle(h);
    if(!created){DeleteFileW(stage.c_str());wchar_t msg[160];swprintf_s(msg,L"XWALL loader: cannot start inner engine (winerror=%lu)",spawnError);return say(msg);}
    BOOL removedNow=DeleteFileW(stage.c_str());
    CloseHandle(pi.hThread);
    WaitForSingleObject(pi.hProcess,INFINITE);DWORD exitCode=1;GetExitCodeProcess(pi.hProcess,&exitCode);CloseHandle(pi.hProcess);
    // If the running image prevented immediate unlink, remove it as soon as the inner engine has exited.
    for(unsigned i=0;i<150&&!removedNow;i++){if(DeleteFileW(stage.c_str()))removedNow=TRUE;else Sleep(20);}
    return static_cast<int>(exitCode);
}
}

// Final binary: /SUBSYSTEM:WINDOWS /ENTRY:wWinMainCRTStartup. No console is
// allocated for GUI use; command-line diagnostics reuse an existing terminal.
int WINAPI wWinMain(HINSTANCE,HINSTANCE,PWSTR,int){
    adoptExistingTerminalIfAny();
    return launchProtected();
}
