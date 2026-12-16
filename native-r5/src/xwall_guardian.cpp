// XWALL-R5 Guardian: native license gate + sealed payload prototype. No dongle protocol constants exist here in plaintext.
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <vector>
#include <string>
#include <string_view>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <algorithm>
#include <tlhelp32.h>
#include <thread>
#include <atomic>
#include <shellapi.h>
#include <shlobj.h>
#pragma comment(lib,"bcrypt.lib")
#pragma comment(lib,"advapi32.lib")
#pragma comment(lib,"shell32.lib")
#pragma comment(lib,"ole32.lib")
#pragma comment(lib,"user32.lib")
#pragma comment(lib,"gdi32.lib")
#pragma comment(lib,"comdlg32.lib")
#include "generated\public_key.inc"
#include "generated\payload_blob.inc"
namespace {
constexpr uint32_t kIterations=310000;
constexpr size_t kBody=160,kSig=512,kToken=672;
const char kKdfLabel[]="XWALL-R6-KDF-SALT|";
const char kPayloadAad[]="XWALL-R6-PAYLOAD-GCM-V1";
bool ntok(NTSTATUS s){return (LONG)s>=0;}
std::wstring wide(std::string_view s){return std::wstring(s.begin(),s.end());}
std::string hex(const unsigned char* p,size_t n){static const char d[]="0123456789abcdef";std::string s;s.resize(n*2);for(size_t i=0;i<n;i++){s[2*i]=d[p[i]>>4];s[2*i+1]=d[p[i]&15];}return s;}
bool unhex(std::string_view s,unsigned char* out,size_t n){if(s.size()!=2*n)return false;auto nib=[](char c)->int{if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;if(c>='A'&&c<='F')return c-'A'+10;return -1;};for(size_t i=0;i<n;i++){int a=nib(s[2*i]),b=nib(s[2*i+1]);if(a<0||b<0)return false;out[i]=(unsigned char)((a<<4)|b);}return true;}
bool sha256(const unsigned char* data,size_t len,unsigned char out[32]){
 BCRYPT_ALG_HANDLE a=nullptr;BCRYPT_HASH_HANDLE h=nullptr;bool ok=false;
 if(ntok(BCryptOpenAlgorithmProvider(&a,BCRYPT_SHA256_ALGORITHM,nullptr,0))){if(ntok(BCryptCreateHash(a,&h,nullptr,0,nullptr,0,0))){if(ntok(BCryptHashData(h,(PUCHAR)data,(ULONG)len,0))&&ntok(BCryptFinishHash(h,out,32,0)))ok=true;BCryptDestroyHash(h);}BCryptCloseAlgorithmProvider(a,0);}return ok;
}
bool eqconst(const unsigned char*a,const unsigned char*b,size_t n){unsigned char x=0;for(size_t i=0;i<n;i++)x|=a[i]^b[i];return x==0;}
bool regstr(HKEY root,const wchar_t* sub,const wchar_t* name,std::wstring& out){DWORD type=0,cb=0;if(RegGetValueW(root,sub,name,RRF_RT_REG_SZ,nullptr,nullptr,&cb)!=ERROR_SUCCESS||cb==0||cb>8192)return false;std::vector<wchar_t>b(cb/sizeof(wchar_t)+1);if(RegGetValueW(root,sub,name,RRF_RT_REG_SZ,&type,b.data(),&cb)!=ERROR_SUCCESS)return false;out.assign(b.data());return !out.empty();}
bool biosUuid(std::string& out){
 DWORD sz=GetSystemFirmwareTable('RSMB',0,nullptr,0);if(sz<8||sz>16*1024*1024)return false;std::vector<unsigned char>t(sz);if(!GetSystemFirmwareTable('RSMB',0,t.data(),sz))return false;const unsigned char*p=t.data()+8,*end=t.data()+t.size();while(p+4<=end){unsigned type=p[0],len=p[1];if(type==127||len<4)break;if(type==1&&len>=0x19){bool zero=true;for(int i=0;i<16;i++)if(p[8+i]!=0&&p[8+i]!=0xff)zero=false;if(!zero){out=hex(p+8,16);return true;}}const unsigned char*q=p+len;while(q+1<end&&!(q[0]==0&&q[1]==0))++q;if(q+1>=end)break;p=q+2;}return false;
}
bool machineDigest(unsigned char out[32]){
 std::wstring guid;if(!regstr(HKEY_LOCAL_MACHINE,L"SOFTWARE\\Microsoft\\Cryptography",L"MachineGuid",guid))return false;
 wchar_t win[MAX_PATH];if(!GetWindowsDirectoryW(win,MAX_PATH))return false;wchar_t root[4]={win[0],L':',L'\\',0};DWORD vol=0;if(!GetVolumeInformationW(root,nullptr,0,&vol,nullptr,nullptr,nullptr,0))return false;
 std::string uuid;if(!biosUuid(uuid))uuid="UNAVAILABLE";char ser[16];std::snprintf(ser,sizeof(ser),"%08lx",(unsigned long)vol);
 std::string raw="XWALL-R5-MID-v1|";for(wchar_t c:guid){if(c<128)raw.push_back((char)c);}raw+="|" + std::string(ser)+"|"+uuid;return sha256((const unsigned char*)raw.data(),raw.size(),out);
}
bool aesGcm(bool enc,const unsigned char key[32],const unsigned char* nonce,size_t nlen,const unsigned char* aad,size_t alen,const unsigned char* in,size_t len,unsigned char* out,const unsigned char tag[16]){
 BCRYPT_ALG_HANDLE alg=nullptr;BCRYPT_KEY_HANDLE keyh=nullptr;bool ok=false;
 if(!ntok(BCryptOpenAlgorithmProvider(&alg,BCRYPT_AES_ALGORITHM,MS_PRIMITIVE_PROVIDER,0)))return false;
 if(!ntok(BCryptSetProperty(alg,BCRYPT_CHAINING_MODE,(PUCHAR)BCRYPT_CHAIN_MODE_GCM,(ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),0))){BCryptCloseAlgorithmProvider(alg,0);return false;}
 if(ntok(BCryptGenerateSymmetricKey(alg,&keyh,nullptr,0,(PUCHAR)key,32,0))){
  BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;BCRYPT_INIT_AUTH_MODE_INFO(info);info.pbNonce=(PUCHAR)nonce;info.cbNonce=(ULONG)nlen;info.pbAuthData=(PUCHAR)aad;info.cbAuthData=(ULONG)alen;info.pbTag=(PUCHAR)tag;info.cbTag=16;ULONG done=0;NTSTATUS st=enc?BCryptEncrypt(keyh,(PUCHAR)in,(ULONG)len,&info,nullptr,0,out,(ULONG)len,&done,0):BCryptDecrypt(keyh,(PUCHAR)in,(ULONG)len,&info,nullptr,0,out,(ULONG)len,&done,0);ok=ntok(st)&&done==len;BCryptDestroyKey(keyh);
 }
 BCryptCloseAlgorithmProvider(alg,0);return ok;
}
bool sha512(const unsigned char* data,size_t len,unsigned char out[64]){
 BCRYPT_ALG_HANDLE a=nullptr;BCRYPT_HASH_HANDLE h=nullptr;bool ok=false;if(ntok(BCryptOpenAlgorithmProvider(&a,BCRYPT_SHA512_ALGORITHM,nullptr,0))){if(ntok(BCryptCreateHash(a,&h,nullptr,0,nullptr,0,0))){if(ntok(BCryptHashData(h,(PUCHAR)data,(ULONG)len,0))&&ntok(BCryptFinishHash(h,out,64,0)))ok=true;BCryptDestroyHash(h);}BCryptCloseAlgorithmProvider(a,0);}return ok;
}
bool verifyRsaSha256(const unsigned char* msg,size_t n,const unsigned char* sig){
 unsigned char hash[64];if(!sha512(msg,n,hash))return false;BCRYPT_ALG_HANDLE alg=nullptr;BCRYPT_KEY_HANDLE key=nullptr;bool ok=false;
 if(ntok(BCryptOpenAlgorithmProvider(&alg,BCRYPT_RSA_ALGORITHM,MS_PRIMITIVE_PROVIDER,0))){if(ntok(BCryptImportKeyPair(alg,nullptr,BCRYPT_RSAPUBLIC_BLOB,&key,(PUCHAR)kIssuerPublicBlob,kIssuerPublicBlobLen,0))){BCRYPT_PSS_PADDING_INFO pss{};pss.pszAlgId=BCRYPT_SHA512_ALGORITHM;pss.cbSalt=64;ok=ntok(BCryptVerifySignature(key,&pss,hash,64,(PUCHAR)sig,kSig,BCRYPT_PAD_PSS));BCryptDestroyKey(key);}BCryptCloseAlgorithmProvider(alg,0);}return ok;
}
uint16_t u16(const unsigned char*p){return (uint16_t)(p[0]|(p[1]<<8));}
uint64_t u64(const unsigned char*p){uint64_t x=0;for(int i=0;i<8;i++)x|=(uint64_t)p[i]<<(8*i);return x;}
bool unwrapCek(const std::vector<unsigned char>& tok,const unsigned char machine[32],unsigned char cek[32]){
 unsigned char aad[68];std::memcpy(aad,tok.data(),48);std::memcpy(aad+48,tok.data()+140,20);std::vector<unsigned char> sb;size_t ll=strlen(kKdfLabel);sb.insert(sb.end(),(const unsigned char*)kKdfLabel,(const unsigned char*)kKdfLabel+ll);sb.insert(sb.end(),tok.data()+32,tok.data()+48);sb.insert(sb.end(),tok.data()+140,tok.data()+156);sb.insert(sb.end(),machine,machine+32);unsigned char salt[32];if(!sha256(sb.data(),sb.size(),salt))return false;
 unsigned char wrapped[32];std::memcpy(wrapped,tok.data()+92,32);unsigned char tag[16];std::memcpy(tag,tok.data()+124,16);
 BCRYPT_ALG_HANDLE alg=nullptr;bool ok=false;if(ntok(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA512_ALGORITHM,nullptr,BCRYPT_ALG_HANDLE_HMAC_FLAG))){unsigned char kek[32];if(ntok(BCryptDeriveKeyPBKDF2(alg,(PUCHAR)machine,32,salt,32,kIterations,kek,32,0))){ok=aesGcm(false,kek,tok.data()+80,12,aad,68,wrapped,32,cek,tag);SecureZeroMemory(kek,32);}BCryptCloseAlgorithmProvider(alg,0);}return ok;
}
int fail(const char* code){std::fprintf(stderr,"LICENSE_DENIED %s\n",code);return 2;}
}
namespace {
thread_local const char* g_engineError=nullptr;
thread_local char g_engineDetail[128]={};
int engineFail(const char* c){g_engineError=c;std::fprintf(stderr,"ENGINE_DENIED %s\n",c);return 3;}
bool dumpFile(const std::wstring& path,const unsigned char*data,size_t len){HANDLE h=CreateFileW(path.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_TEMPORARY|FILE_FLAG_WRITE_THROUGH,nullptr);if(h==INVALID_HANDLE_VALUE)return false;DWORD wr=0;bool ok=WriteFile(h,data,(DWORD)len,&wr,nullptr)&&wr==len;FlushFileBuffers(h);CloseHandle(h);if(!ok)DeleteFileW(path.c_str());return ok;}
DWORD findModule(DWORD pid,const wchar_t* target){for(int tries=0;tries<400;tries++){HANDLE snap=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32,pid);if(snap!=INVALID_HANDLE_VALUE){MODULEENTRY32W me{};me.dwSize=sizeof(me);if(Module32FirstW(snap,&me)){do{if(_wcsicmp(me.szModule,target)==0){DWORD base=(DWORD)(uintptr_t)me.modBaseAddr;CloseHandle(snap);return base;}}while(Module32NextW(snap,&me));}CloseHandle(snap);}Sleep(25);}return 0;}
int runEngine(const std::vector<unsigned char>& payload,const std::wstring& exe,unsigned long smokeMs,HWND notifyWnd=nullptr,WPARAM notifyKind=0){
 if(payload.size()<2||payload[0]!='M'||payload[1]!='Z')return engineFail("DECRYPTED_PAYLOAD_NOT_PE");
 wchar_t temp[MAX_PATH];DWORD tn=GetTempPathW(MAX_PATH,temp);if(tn==0||tn>=MAX_PATH)return engineFail("TEMP_PATH");std::wstring dllPath=std::wstring(temp,tn)+L"xwr5_"+std::to_wstring(GetCurrentProcessId())+L"_"+std::to_wstring(GetTickCount64())+L".dll";if(!dumpFile(dllPath,payload.data(),payload.size()))return engineFail("STAGING_WRITE");
 size_t slash=exe.find_last_of(L"\\/");std::wstring workdir=slash==std::wstring::npos?L".":exe.substr(0,slash);std::wstring cmd=L"\""+exe+L"\"";STARTUPINFOW si{};si.cb=sizeof(si);PROCESS_INFORMATION pi{};if(!CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,FALSE,0,nullptr,workdir.c_str(),&si,&pi)){DWORD spawnError=GetLastError();DeleteFileW(dllPath.c_str());return engineFail(spawnError==ERROR_ELEVATION_REQUIRED?"TARGET_CREATE_ELEVATION_REQUIRED":"TARGET_CREATE");}
 DWORD base=findModule(pi.dwProcessId,L"HWKSciCal.dll");if(!base){TerminateProcess(pi.hProcess,1);DeleteFileW(dllPath.c_str());CloseHandle(pi.hThread);CloseHandle(pi.hProcess);return engineFail("TARGET_MODULE_TIMEOUT");}
 size_t bytes=(dllPath.size()+1)*sizeof(wchar_t);void*remote=VirtualAllocEx(pi.hProcess,nullptr,bytes,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);if(!remote||!WriteProcessMemory(pi.hProcess,remote,dllPath.c_str(),bytes,nullptr)){TerminateProcess(pi.hProcess,1);DeleteFileW(dllPath.c_str());CloseHandle(pi.hThread);CloseHandle(pi.hProcess);return engineFail("REMOTE_PATH_WRITE");}
 HMODULE k32=GetModuleHandleW(L"kernel32.dll");FARPROC loadAddr=GetProcAddress(k32,"LoadLibraryW");HANDLE th=CreateRemoteThread(pi.hProcess,nullptr,0,(LPTHREAD_START_ROUTINE)loadAddr,remote,0,nullptr);if(!th){TerminateProcess(pi.hProcess,1);DeleteFileW(dllPath.c_str());CloseHandle(pi.hThread);CloseHandle(pi.hProcess);return engineFail("REMOTE_THREAD");}
 DWORD waitResult=WaitForSingleObject(th,60000);DWORD exitCode=0;GetExitCodeThread(th,&exitCode);CloseHandle(th);VirtualFreeEx(pi.hProcess,remote,0,MEM_RELEASE);BOOL del=DeleteFileW(dllPath.c_str());if(waitResult!=WAIT_OBJECT_0||exitCode==0||exitCode==STILL_ACTIVE){std::snprintf(g_engineDetail,sizeof(g_engineDetail),"LOADLIBRARY_FAILED(code=%lu,wait=%lu)",(unsigned long)exitCode,(unsigned long)waitResult);TerminateProcess(pi.hProcess,1);CloseHandle(pi.hThread);CloseHandle(pi.hProcess);return engineFail(g_engineDetail);}
 std::printf("ENGINE_OK pid=%lu module=0x%lx engine_base=0x%lx staged_file_deleted=%s\n",pi.dwProcessId,(unsigned long)base,(unsigned long)exitCode,del?"yes":"pending");std::fflush(stdout);if(notifyWnd)PostMessageW(notifyWnd,WM_APP+101,notifyKind,(LPARAM)pi.dwProcessId);
 if(smokeMs){Sleep(smokeMs);TerminateProcess(pi.hProcess,0);WaitForSingleObject(pi.hProcess,3000);}
 else WaitForSingleObject(pi.hProcess,INFINITE);
 DWORD targetExit=0;GetExitCodeProcess(pi.hProcess,&targetExit);CloseHandle(pi.hThread);CloseHandle(pi.hProcess);for(int i=0;i<20;i++){if(DeleteFileW(dllPath.c_str())||GetLastError()==ERROR_FILE_NOT_FOUND)break;Sleep(100);}return 0;
}
#include "xwall_gui.h"
}
int main(int argc,char**argv){
 SetConsoleOutputCP(CP_UTF8);unsigned char machine[32];if(!machineDigest(machine)){return fail("MACHINE_ID_UNAVAILABLE");}
 if(argc==1){HWND cw=GetConsoleWindow();if(cw){DWORD cp[4]{};if(GetConsoleProcessList(cp,4)==1)FreeConsole();}return guiSingleInstanceMain(machine);}
 if(argc==2&&std::string_view(argv[1])=="machine-code"){std::printf("%s\n",hex(machine,32).c_str());SecureZeroMemory(machine,32);return 0;}
 bool runMode=false;std::wstring exeArg;unsigned long smokeMs=0;if(argc>=6&&std::string_view(argv[1])=="run"&&std::string_view(argv[2])=="--license"&&std::string_view(argv[4])=="--exe"){runMode=true;exeArg=wide(argv[5]);if(argc==8&&std::string_view(argv[6])=="--smoke-ms")smokeMs=std::strtoul(argv[7],nullptr,10);else if(argc!=6){std::fprintf(stderr,"usage: run --license FILE --exe TARGET [--smoke-ms N]\n");return 64;}}else if(argc!=4||std::string_view(argv[1])!="verify"||std::string_view(argv[2])!="--license"){std::fprintf(stderr,"usage: machine-code | verify --license FILE | run --license FILE --exe TARGET [--smoke-ms N]\n");return 64;}
 FILE*f=nullptr;if(_wfopen_s(&f,(wide(argv[3])+L"").c_str(),L"rb")!=0||!f)return fail("LICENSE_MISSING");std::vector<unsigned char>tok(kToken+1);size_t got=std::fread(tok.data(),1,tok.size(),f);std::fclose(f);if(got!=kToken)return fail("LICENSE_SIZE");
 if(std::memcmp(tok.data(),"XWL6",4)!=0||u16(tok.data()+4)!=2||u16(tok.data()+6)!=1)return fail("LICENSE_FORMAT");
 if(!eqconst(machine,tok.data()+48,32)){SecureZeroMemory(machine,32);return fail("MACHINE_MISMATCH");}
 if(!eqconst(tok.data()+140,kPayloadId,16))return fail("PAYLOAD_ID_MISMATCH");
 if(!verifyRsaSha256(tok.data(),kBody,tok.data()+kBody))return fail("SIGNATURE_INVALID");
 uint64_t issued=u64(tok.data()+8),notBefore=u64(tok.data()+16),expires=u64(tok.data()+24);FILETIME ft;GetSystemTimeAsFileTime(&ft);uint64_t now=(((uint64_t)ft.dwHighDateTime<<32)|ft.dwLowDateTime)/10000000ULL-11644473600ULL;if(now+300<issued)return fail("CLOCK_BEFORE_ISSUE");if(now+300<notBefore)return fail("NOT_YET_VALID");if(now>expires)return fail("LICENSE_EXPIRED");
 unsigned char cek[32];if(!unwrapCek(tok,machine,cek)){SecureZeroMemory(machine,32);return fail("MACHINE_KEY_UNWRAP_FAILED");}SecureZeroMemory(machine,32);
 if(kEncryptedPayloadLen<=28)return fail("PAYLOAD_CONTAINER_INVALID");size_t clen=kEncryptedPayloadLen-28;std::vector<unsigned char>plain(clen);const unsigned char*nonce=kEncryptedPayload+0;unsigned char tag[16];std::memcpy(tag,kEncryptedPayload+12,16);const unsigned char*aad=(const unsigned char*)kPayloadAad;size_t alen=std::strlen(kPayloadAad);
 bool dec=aesGcm(false,cek,nonce,12,aad,alen,kEncryptedPayload+28,clen,plain.data(),tag);SecureZeroMemory(cek,32);if(!dec){SecureZeroMemory(plain.data(),plain.size());return fail("PAYLOAD_AUTH_FAILED");}
 unsigned char digest[32];if(!sha256(plain.data(),plain.size(),digest))return fail("HASH_FAILED");std::string exp="expires="+std::to_string(expires);std::printf("LICENSE_OK %s\nPAYLOAD_OK bytes=%zu sha256=%s\n",exp.c_str(),plain.size(),hex(digest,32).c_str());if(runMode){int rc=runEngine(plain,exeArg,smokeMs);SecureZeroMemory(plain.data(),plain.size());SecureZeroMemory(digest,32);return rc;}SecureZeroMemory(plain.data(),plain.size());SecureZeroMemory(digest,32);return 0;
}