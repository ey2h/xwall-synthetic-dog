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
#include <cfgmgr32.h>
#include <setupapi.h>
#include <devguid.h>
#include <netfw.h>
#pragma comment(lib,"bcrypt.lib")
#pragma comment(lib,"advapi32.lib")
#pragma comment(lib,"shell32.lib")
#pragma comment(lib,"ole32.lib")
#pragma comment(lib,"oleaut32.lib")
#pragma comment(lib,"user32.lib")
#pragma comment(lib,"gdi32.lib")
#pragma comment(lib,"comdlg32.lib")
#pragma comment(lib,"setupapi.lib")
#pragma comment(lib,"cfgmgr32.lib")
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

// ===================== v11: real-dongle guard =====================
// The virtual dog must stay away from any machine where the real ROCKEY6 Smart dongle is active.
// A disabled / errored device node does not count as inserted: the dongle is then unusable and the virtual dog may run.
std::wstring rbLower(const std::wstring& s){std::wstring r=s;for(wchar_t& c:r){if(c>=L'A'&&c<=L'Z')c=(wchar_t)(c-L'A'+L'a');}return r;}
bool rbDongleToken(const wchar_t* s){if(!s)return false;const std::wstring l=rbLower(s);return l.find(L"rockey")!=std::wstring::npos||l.find(L"dongle 32")!=std::wstring::npos||l.find(L"dongle_32")!=std::wstring::npos||l.find(L"dongle32")!=std::wstring::npos||l.find(L"vid_096e&pid_0403")!=std::wstring::npos;}
bool rbDeviceStarted(DEVINST inst){ULONG status=0,problem=0;if(CM_Get_DevNode_Status(&status,&problem,inst,0)!=CR_SUCCESS)return false;return (status&DN_STARTED)!=0&&problem==0;}
bool rbScanDeviceSet(HDEVINFO set){
 SP_DEVINFO_DATA dd{};dd.cbSize=sizeof(dd);
 for(DWORD i=0;SetupDiEnumDeviceInfo(set,i,&dd);++i){
  DWORD type=0;bool match=false;
  const DWORD strProps[]={SPDRP_FRIENDLYNAME,SPDRP_DEVICEDESC};
  for(DWORD prop:strProps){
   std::vector<unsigned char> raw(4096,0);DWORD need=0;
   if(SetupDiGetDeviceRegistryPropertyW(set,&dd,prop,&type,raw.data(),(DWORD)raw.size(),&need)&&(type==REG_SZ||type==REG_MULTI_SZ)){
    wchar_t* s=(wchar_t*)raw.data();const size_t cap=raw.size()/sizeof(wchar_t);s[cap-1]=0;
    if(rbDongleToken(s)){match=true;break;}
   }
  }
  if(!match){
   std::vector<unsigned char> raw(8192,0);DWORD need=0;
   if(SetupDiGetDeviceRegistryPropertyW(set,&dd,SPDRP_HARDWAREID,&type,raw.data(),(DWORD)raw.size(),&need)&&(type==REG_MULTI_SZ||type==REG_SZ)){
    wchar_t* s=(wchar_t*)raw.data();const size_t cap=raw.size()/sizeof(wchar_t);s[cap-1]=0;
    for(wchar_t* p=s;*p;p+=wcslen(p)+1){if(rbDongleToken(p)){match=true;break;}}
   }
  }
  if(match&&rbDeviceStarted(dd.DevInst))return true;
 }
 return false;
}
bool realDonglePresent(){
 HDEVINFO disk=SetupDiGetClassDevsW(&GUID_DEVCLASS_DISKDRIVE,nullptr,nullptr,DIGCF_PRESENT);
 if(disk!=INVALID_HANDLE_VALUE){bool f=rbScanDeviceSet(disk);SetupDiDestroyDeviceInfoList(disk);if(f)return true;}
 HDEVINFO all=SetupDiGetClassDevsW(nullptr,nullptr,nullptr,DIGCF_PRESENT|DIGCF_ALLCLASSES);
 if(all!=INVALID_HANDLE_VALUE){bool f=rbScanDeviceSet(all);SetupDiDestroyDeviceInfoList(all);if(f)return true;}
 return false;
}

// ===================== v11: genuine-config snapshot / rollback =====================
// The original XWall app appends the synthetic identity to %LOCALAPPDATA%\HWKSoft\XWall\hwksoftconfig.ini
// [BlockInfo] while it runs under the virtual dog.  That history is what later makes the real dongle look cloned.
// Snapshot the licensing-relevant ini files before the first launch of a virtual session; restore them as soon as
// the last managed target exits, again when the launcher exits, and recover a stale snapshot at the next GUI start.
const wchar_t* const kRbIniNames[]={L"hwksoftconfig.ini",L"hwutil.ini",L"HWKAutoUpdate.ini"};
SRWLOCK g_rbLock=SRWLOCK_INIT;
int g_rbActive=0;
std::wstring rbLocalAppData(){wchar_t b[32768];DWORD n=GetEnvironmentVariableW(L"LOCALAPPDATA",b,32768);if(!n||n>=32768)return L"";return std::wstring(b,n);}
std::wstring rbGuardDir(){std::wstring b=rbLocalAppData();return b.empty()?L"":b+L"\\XWallNativeR5";}
std::wstring rbConfigDir(){std::wstring b=rbLocalAppData();return b.empty()?L"":b+L"\\HWKSoft\\XWall";}
std::wstring rbDir(){std::wstring b=rbGuardDir();return b.empty()?L"":b+L"\\rollback";}
std::wstring rbStatePath(){return rbDir()+L"\\session.armed";}
bool rbIsFile(const std::wstring& p){DWORD a=GetFileAttributesW(p.c_str());return a!=INVALID_FILE_ATTRIBUTES&&!(a&FILE_ATTRIBUTE_DIRECTORY);}
bool rbReadFile(const std::wstring& p,std::vector<unsigned char>& out){out.clear();HANDLE h=CreateFileW(p.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_SEQUENTIAL_SCAN,nullptr);if(h==INVALID_HANDLE_VALUE)return false;LARGE_INTEGER sz{};if(!GetFileSizeEx(h,&sz)||sz.QuadPart<0||sz.QuadPart>32*1024*1024){CloseHandle(h);return false;}out.resize((size_t)sz.QuadPart);size_t got=0;while(got<out.size()){DWORD n=0;if(!ReadFile(h,out.data()+got,(DWORD)std::min<size_t>(out.size()-got,1u<<20),&n,nullptr)||n==0)break;got+=n;}CloseHandle(h);if(got!=out.size()){out.clear();return false;}return true;}
bool rbSameContent(const std::wstring&a,const std::wstring&b){std::vector<unsigned char> x,y;if(!rbReadFile(a,x)||!rbReadFile(b,y))return false;return x==y;}
void rbLog(const std::string& s){std::wstring d=rbGuardDir();if(d.empty())return;std::wstring p=d+L"\\rollback.log";HANDLE h=CreateFileW(p.c_str(),FILE_APPEND_DATA,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);if(h==INVALID_HANDLE_VALUE)return;SYSTEMTIME st{};GetLocalTime(&st);char ts[48];std::snprintf(ts,sizeof(ts),"%04d-%02d-%02d %02d:%02d:%02d ",st.wYear,st.wMonth,st.wDay,st.wHour,st.wMinute,st.wSecond);std::string line=std::string(ts)+s+"\r\n";DWORD wr=0;WriteFile(h,line.data(),(DWORD)line.size(),&wr,nullptr);CloseHandle(h);}
void rbDeleteBackups(const std::wstring& rd){for(const wchar_t* name:kRbIniNames){std::wstring o=std::wstring(rd)+L"\\"+name;DeleteFileW((o+L".orig").c_str());DeleteFileW((o+L".absent").c_str());}DeleteFileW(rbStatePath().c_str());}
bool rbBeginLocked(){
 std::wstring rd=rbDir();if(rd.empty())return false;
 if(rbIsFile(rbStatePath()))return true;
 std::wstring base=rbGuardDir();if(!base.empty())CreateDirectoryW(base.c_str(),nullptr);
 if(!CreateDirectoryW(rd.c_str(),nullptr)&&GetLastError()!=ERROR_ALREADY_EXISTS)return false;
 rbDeleteBackups(rd);
 std::wstring srcDir=rbConfigDir();
 for(const wchar_t* name:kRbIniNames){
  std::wstring src=srcDir+L"\\"+name;std::wstring dst=rd+L"\\"+name;
  if(rbIsFile(src)){if(!CopyFileW(src.c_str(),(dst+L".orig").c_str(),FALSE)){rbDeleteBackups(rd);return false;}}
  else{HANDLE h=CreateFileW((dst+L".absent").c_str(),GENERIC_WRITE,0,nullptr,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);if(h==INVALID_HANDLE_VALUE){rbDeleteBackups(rd);return false;}CloseHandle(h);}
 }
 HANDLE h=CreateFileW(rbStatePath().c_str(),GENERIC_WRITE,0,nullptr,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);if(h==INVALID_HANDLE_VALUE){rbDeleteBackups(rd);return false;}const char tag[]="armed-v1\n";DWORD wr=0;WriteFile(h,tag,(DWORD)(sizeof(tag)-1),&wr,nullptr);FlushFileBuffers(h);CloseHandle(h);
 rbLog("CONFIG_SNAPSHOT armed");return true;
}
bool rbRestoreCore(int* changed){
 if(changed)*changed=0;std::wstring rd=rbDir();if(rd.empty())return false;if(!rbIsFile(rbStatePath()))return true;
 std::wstring curDir=rbConfigDir();bool ok=true;int cnt=0;
 for(const wchar_t* name:kRbIniNames){
  std::wstring base=rd+L"\\"+name,orig=base+L".orig",absent=base+L".absent",cur=curDir+L"\\"+name;
  if(rbIsFile(orig)){
   if(!rbSameContent(orig,cur)){
    std::wstring tmp=cur+L".xwrestore-"+std::to_wstring(GetCurrentProcessId())+L".tmp";DeleteFileW(tmp.c_str());
    if(!CopyFileW(orig.c_str(),tmp.c_str(),FALSE)){ok=false;continue;}
    if(!MoveFileExW(tmp.c_str(),cur.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)){DeleteFileW(tmp.c_str());ok=false;continue;}
    cnt++;
   }
  }else if(rbIsFile(absent)){
   if(rbIsFile(cur)){if(DeleteFileW(cur.c_str()))cnt++;else ok=false;}
  }else{ok=false;}
 }
 if(ok)rbDeleteBackups(rd);
 if(changed)*changed=cnt;return ok;
}
void rbCleanupAll();
void rbCleanupStaleRuntime();
extern char g_cleanupSummary[256];
struct RbSession{
 bool active=false;
 bool begin(){AcquireSRWLockExclusive(&g_rbLock);bool ok=rbBeginLocked();if(ok){g_rbActive++;active=true;}ReleaseSRWLockExclusive(&g_rbLock);return ok;}
 ~RbSession(){if(!active)return;bool restore=false;AcquireSRWLockExclusive(&g_rbLock);if(--g_rbActive<=0){g_rbActive=0;restore=true;}ReleaseSRWLockExclusive(&g_rbLock);if(restore){int changed=0;bool ok=rbRestoreCore(&changed);char line[160];if(ok){std::snprintf(line,sizeof(line),"CONFIG_RESTORE_OK changed=%d",changed);rbLog(line);rbCleanupAll();}else{std::snprintf(line,sizeof(line),"CONFIG_RESTORE_FAILED changed=%d",changed);rbLog(line);std::snprintf(g_cleanupSummary,sizeof(g_cleanupSummary),"restore_failed changed=%d backups_kept=yes",changed);std::fprintf(stderr,"CONFIG_RESTORE_FAILED changed=%d backups_kept=yes\n",changed);}}}
};
bool rbRestoreNow(int* changed){AcquireSRWLockExclusive(&g_rbLock);bool ok=rbRestoreCore(changed);ReleaseSRWLockExclusive(&g_rbLock);return ok;}
bool rbRecoverAtStartup(int* changed){AcquireSRWLockExclusive(&g_rbLock);bool had=rbIsFile(rbStatePath());bool ok=true;if(g_rbActive==0&&had)ok=rbRestoreCore(changed);ReleaseSRWLockExclusive(&g_rbLock);if(had&&changed&&*changed>0){char line[160];std::snprintf(line,sizeof(line),"CONFIG_RESTORE_%s changed=%d (startup recovery)",ok?"OK":"FAILED",*changed);rbLog(line);}if(ok)rbCleanupStaleRuntime();return ok;}

// ===================== v11.1: purge every virtual-dog trace on exit =====================
// Order is always: restore genuine configuration -> remove backups/logs -> remove staged temp hook DLLs ->
// remove the saved guardian license and registry preference.  Nothing the virtual dog wrote remains on disk.
struct RbCleanupReport{int dlls=0;int files=0;bool hadLicense=false;bool dirGone=false;bool regOk=false;};
RbCleanupReport g_lastCleanup;
char g_cleanupSummary[256]={0};
std::wstring rbExeDir(){wchar_t b[32768];DWORD n=GetEnvironmentVariableW(L"XWALL_PACKED_HOST_V1",b,32768);if(!n||n>=32768){n=GetModuleFileNameW(nullptr,b,32768);if(!n||n>=32768)return L"";}std::wstring s(b,n);size_t p=s.find_last_of(L"\\/");return p==std::wstring::npos?L"":s.substr(0,p);}
bool rbPidAlive(DWORD pid){if(!pid)return false;HANDLE h=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);if(!h)return false;DWORD code=0;bool alive=GetExitCodeProcess(h,&code)&&code==STILL_ACTIVE;CloseHandle(h);return alive;}
int rbPurgeStagedDlls(){
 wchar_t tmp[MAX_PATH];DWORD n=GetTempPathW(MAX_PATH,tmp);if(!n||n>=MAX_PATH)return 0;
 std::wstring dir(tmp,n);std::wstring pat=dir+L"xwr5_*.dll";WIN32_FIND_DATAW fd{};int cnt=0;HANDLE h=FindFirstFileW(pat.c_str(),&fd);
 if(h!=INVALID_HANDLE_VALUE){do{
  if(fd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)continue;
  wchar_t* end=nullptr;unsigned long pid=wcstoul(fd.cFileName+5,&end,10);
  if(pid!=0&&pid!=GetCurrentProcessId()&&rbPidAlive(pid))continue; // staged by another live guardian instance
  std::wstring full=dir+fd.cFileName;SetFileAttributesW(full.c_str(),FILE_ATTRIBUTE_NORMAL);
  if(DeleteFileW(full.c_str()))cnt++;
 }while(FindNextFileW(h,&fd));FindClose(h);}return cnt;
}
int rbDeleteTree(const std::wstring& dir){
 int cnt=0;std::wstring pat=dir+L"\\*";WIN32_FIND_DATAW fd{};HANDLE h=FindFirstFileW(pat.c_str(),&fd);
 if(h!=INVALID_HANDLE_VALUE){do{
  if(wcscmp(fd.cFileName,L".")==0||wcscmp(fd.cFileName,L"..")==0)continue;
  std::wstring full=dir+L"\\"+fd.cFileName;
  if((fd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)&&!(fd.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)){cnt+=rbDeleteTree(full);SetFileAttributesW(full.c_str(),FILE_ATTRIBUTE_NORMAL);RemoveDirectoryW(full.c_str());}
  else if(!(fd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)){SetFileAttributesW(full.c_str(),FILE_ATTRIBUTE_NORMAL);if(DeleteFileW(full.c_str()))cnt++;}
 }while(FindNextFileW(h,&fd));FindClose(h);}RemoveDirectoryW(dir.c_str());return cnt;
}
void rbCleanupAll(){
 RbCleanupReport rep;rep.dlls=rbPurgeStagedDlls();std::wstring gd=rbGuardDir();
 if(!gd.empty()){rep.hadLicense=rbIsFile(gd+L"\\license.xwlic");rep.files=rbDeleteTree(gd);rep.dirGone=GetFileAttributesW(gd.c_str())==INVALID_FILE_ATTRIBUTES;}
 else rep.dirGone=true;
 LONG rr=RegDeleteTreeW(HKEY_CURRENT_USER,L"Software\\XWallNativeR5");rep.regOk=(rr==ERROR_SUCCESS||rr==ERROR_FILE_NOT_FOUND);
 g_lastCleanup=rep;
 std::snprintf(g_cleanupSummary,sizeof(g_cleanupSummary),"temp_dll=%d guard_files=%d license=%s guard_dir=%s registry=%s",rep.dlls,rep.files,rep.hadLicense?"deleted":"absent",rep.dirGone?"deleted":"present",rep.regOk?"deleted":"absent_or_error");
}
void rbCleanupStaleRuntime(){
 rbPurgeStagedDlls();std::wstring gd=rbGuardDir();if(gd.empty())return;
 if(rbIsFile(rbStatePath()))return; // a failed restore keeps its backups for a retry
 DeleteFileW((gd+L"\\rollback.log").c_str());RemoveDirectoryW(rbDir().c_str());
}

#include "xwall_netguard.h"
bool dumpFile(const std::wstring& path,const unsigned char*data,size_t len){HANDLE h=CreateFileW(path.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_TEMPORARY|FILE_FLAG_WRITE_THROUGH,nullptr);if(h==INVALID_HANDLE_VALUE)return false;DWORD wr=0;bool ok=WriteFile(h,data,(DWORD)len,&wr,nullptr)&&wr==len;FlushFileBuffers(h);CloseHandle(h);if(!ok)DeleteFileW(path.c_str());return ok;}
DWORD findModule(DWORD pid,const wchar_t* target){for(int tries=0;tries<400;tries++){HANDLE snap=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32,pid);if(snap!=INVALID_HANDLE_VALUE){MODULEENTRY32W me{};me.dwSize=sizeof(me);if(Module32FirstW(snap,&me)){do{if(_wcsicmp(me.szModule,target)==0){DWORD base=(DWORD)(uintptr_t)me.modBaseAddr;CloseHandle(snap);return base;}}while(Module32NextW(snap,&me));}CloseHandle(snap);}Sleep(25);}return 0;}
int runEngine(const std::vector<unsigned char>& payload,const std::wstring& exe,unsigned long smokeMs,HWND notifyWnd=nullptr,WPARAM notifyKind=0){
 if(realDonglePresent())return engineFail("REAL_DONGLE_PRESENT");
 if(!fwTargetBlocked(exe))return engineFail("NETWORK_NOT_BLOCKED");
 RbSession cfgSession;if(!cfgSession.begin())return engineFail("CONFIG_BACKUP_FAILED");
 if(realDonglePresent())return engineFail("REAL_DONGLE_PRESENT");
 if(!fwTargetBlocked(exe))return engineFail("NETWORK_NOT_BLOCKED");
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
 SetConsoleOutputCP(CP_UTF8);
 std::string_view early=argc>=2?std::string_view(argv[1]):std::string_view();
 if(argc==2&&early=="dongle-status"){bool p=realDonglePresent();std::printf("%s\n",p?"DONGLE_PRESENT":"DONGLE_ABSENT");return p?10:0;}
 if(argc==2&&early=="network-status"){bool b=fwNetworkBlocked(fwDefaultOrigDir());std::printf("%s\n",b?"NETWORK_BLOCKED":"NETWORK_OPEN");return b?10:0;}
 if(argc==2&&early=="block-network"){int a=0,r=0;bool ok=fwBlockNetwork(fwDefaultOrigDir(),&a,&r);std::printf("NETWORK_BLOCK %s added=%d rebuilt=%d\n",ok?"OK":"FAILED",a,r);if(!ok)std::fprintf(stderr,"FW_ERROR step=%ld hr=0x%08lx\n",g_fwDebugStep,(unsigned long)g_fwDebugHr);return ok?0:1;}
 if(argc==2&&early=="restore-network"){int rem=0;bool ok=fwRestoreNetwork(&rem);std::printf("NETWORK_RESTORE %s removed=%d\n",ok?"OK":"FAILED",rem);return ok?0:1;}
 if(argc==2&&early=="restore-config"){int changed=0;bool ok=rbRestoreNow(&changed);std::printf("CONFIG_RESTORE %s changed=%d\n",ok?"OK":"FAILED",changed);if(ok){rbCleanupAll();std::printf("CLEANUP %s\n",g_cleanupSummary);}return ok?0:1;}
 if(argc==1||early=="run"){
  if(realDonglePresent()){
   if(argc==1){HWND cw=GetConsoleWindow();if(cw){DWORD cp[4]{};if(GetConsoleProcessList(cp,4)==1)FreeConsole();}MessageBoxW(nullptr,L"检测到本机已插入实体加密狗（ROCKEY6 Smart）。\n\n为避免虚拟身份写入正版使用记录、导致正版被锁定，本虚拟狗启动器不运行。\n\n请拔出实体加密狗后再使用本工具；正版软件可直接运行。",L"XWALL 原生虚拟狗 · 实体狗在位保护",MB_OK|MB_ICONWARNING|MB_SETFOREGROUND);}
   else std::fprintf(stderr,"DONGLE_PRESENT real hardware dongle is active; virtual dog refuses to run\n");
   return 4;
  }
 }
 unsigned char machine[32];if(!machineDigest(machine)){return fail("MACHINE_ID_UNAVAILABLE");}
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
  unsigned char digest[32];if(!sha256(plain.data(),plain.size(),digest))return fail("HASH_FAILED");std::string exp="expires="+std::to_string(expires);std::printf("LICENSE_OK %s\nPAYLOAD_OK bytes=%zu sha256=%s\n",exp.c_str(),plain.size(),hex(digest,32).c_str());if(runMode){int rc=runEngine(plain,exeArg,smokeMs);if(g_cleanupSummary[0])std::printf("CLEANUP %s\n",g_cleanupSummary);std::fflush(stdout);SecureZeroMemory(plain.data(),plain.size());SecureZeroMemory(digest,32);return rc;}SecureZeroMemory(plain.data(),plain.size());SecureZeroMemory(digest,32);return 0;
}
