// Fresh R5 native hook engine. Built independently from the verified Frida prototype behavior.
#define NOMINMAX
#include <windows.h>
#pragma comment(lib,"user32.lib")
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
namespace {
HMODULE g_self=nullptr;wchar_t g_log[MAX_PATH]={};volatile LONG g_logged=0;volatile LONG g_ready=0;
void logline(const char* s){if(!g_log[0])return;HANDLE h=CreateFileW(g_log,FILE_APPEND_DATA,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);if(h!=INVALID_HANDLE_VALUE){DWORD n=(DWORD)strlen(s);DWORD w=0;WriteFile(h,s,n,&w,nullptr);CloseHandle(h);}}
const unsigned char SYNTH_ID[16]={0x81,0x70,0x6f,0x5e,0x4d,0x3c,0x2b,0x1a,0xa1,0xb2,0xc3,0xd4,0xe5,0xf6,0x07,0x18};
const unsigned char SYNTH_KEY[8]={1,2,3,4,5,6,7,8};
const unsigned char SYNTH_ZERO[40]={0};
const unsigned char SYNTH_LICENSE_DECODED[27]={0x11,0x22,0x33,0x44,0x31,0x41,0x32,0x42,0x33,0x43,0x34,0x44,0x30,0x31,0x46,0x46,0x46,0x46,0x30,0x30,0x30,0x30,0x00,0x55,0x66,0x77,0x88};
const unsigned char SYNTH_NEXT_DECODED[20]={0xaa,0xbb,0xcc,0xdd,0xb7,0x30,0x30,0x31,0x46,0x46,0x46,0x46,0x30,0x30,0x30,0x30,0x12,0x34,0x56,0x78};
inline void w16(unsigned char*p,uint16_t v){p[0]=(unsigned char)v;p[1]=(unsigned char)(v>>8);}
void answer(unsigned char*buf,const unsigned char*p,size_t n){w16(buf,(uint16_t)n);if(n)memcpy(buf+2,p,n);}
uint32_t rd32(const unsigned char*p){uint32_t v;memcpy(&v,p,4);return v;}
uint32_t bswap32(uint32_t x){return (x>>24)|((x>>8)&0xff00)|((x<<8)&0xff0000)|(x<<24);}
void randomForTick(uint32_t t,unsigned char out[32]){uint32_t s=t;for(int i=0;i<4;i++){s=s*214013u+2531011u;uint32_t v=(s>>16)&0x7fff;out[i*8]=0;out[i*8+1]=0;out[i*8+2]=(unsigned char)(v>>8);out[i*8+3]=(unsigned char)v;out[i*8+4]=0x30;out[i*8+5]=0x30;out[i*8+6]=0x31;out[i*8+7]=0x46;}}
int hook_low(int,uint32_t cmd,unsigned char*buf){
 char line[160];if(!buf){logline("error null_buffer\r\n");return (int)0xA010000A;}
 if(cmd==0xFF1C00){memcpy(buf,SYNTH_ID,16);logline("low synthetic identity16\r\n");return 0;}
 if(cmd==0xFF1A00){memcpy(buf,SYNTH_KEY,8);logline("low synthetic key8\r\n");return 0;}
 if(cmd==0x03000000){uint16_t sub=0;memcpy(&sub,buf,2);if(sub==0x1632){answer(buf,SYNTH_ZERO,40);logline("low synthetic 0x1632 placeholder\r\n");return 0;}if(sub==0x1620){answer(buf,SYNTH_ZERO,32);logline("low synthetic 0x1620 placeholder\r\n");return 0;}if(sub==0x1636){uint32_t tick=bswap32(rd32(buf+4));unsigned char payload[32];randomForTick(tick,payload);answer(buf,payload,32);std::snprintf(line,sizeof(line),"low 0x3000000 0x1636 tick=%u\r\n",tick);logline(line);return 0;}if(sub==0x1626){double x=0,y=0;memcpy(&x,buf+4,8);y=x*3.14159265358979323846/180.0;w16(buf,8);memcpy(buf+2,&y,8);logline("low 0x3000000 0x1626\r\n");return 0;}if(sub==0x1628){double a=0,b=0;memcpy(&a,buf+4,8);memcpy(&b,buf+12,8);int ok=b>=a?1:0;w16(buf,1);buf[2]=(unsigned char)ok;std::snprintf(line,sizeof(line),"low 0x3000000 0x1628 result=%d\r\n",ok);logline(line);return 0;}std::snprintf(line,sizeof(line),"error unknown_subtype=0x%04x\r\n",(unsigned)sub);logline(line);w16(buf,0);return (int)0xA010000A;}
 std::snprintf(line,sizeof(line),"error unknown_cmd=0x%08x\r\n",cmd);logline(line);return (int)0xA010000A;
}
int hook_open(void*self){if(!self)return -1;*reinterpret_cast<int*>((char*)self+72)=0;*reinterpret_cast<volatile unsigned char*>((char*)self+76)=1;logline("DoOpen ok\r\n");return 0;}
int hook_random_open(void*){logline("DoRandomOpen ok\r\n");return 0;}
void hook_close(void*self){if(self){*reinterpret_cast<int*>((char*)self+72)=-1;*reinterpret_cast<volatile unsigned char*>((char*)self+76)=0;}logline("DoClose ok\r\n");}
using DecodeFn=void(__fastcall*)(const void*,void*,int);
DecodeFn g_real_decode=nullptr;
void __fastcall hooked_decode(const void*src,void*dst,int codec){uint8_t* sp=nullptr;uint32_t slen=0;if(src)sp=*reinterpret_cast<uint8_t* const*>(src);if(sp)slen=*reinterpret_cast<uint32_t*>(sp+8);if(g_real_decode)g_real_decode(src,dst,codec);if(codec!=-10||!src||!dst)return;__try{uint8_t* dp=*reinterpret_cast<uint8_t* const*>(dst);if(!dp)return;if(slen==40){memcpy(dp+12,SYNTH_LICENSE_DECODED,27);*reinterpret_cast<uint32_t*>(dp+8)=27;logline("semantic synthetic license state applied\r\n");}else if(slen==32){memcpy(dp+12,SYNTH_NEXT_DECODED,20);*reinterpret_cast<uint32_t*>(dp+8)=20;logline("semantic synthetic next state applied\r\n");}}__except(EXCEPTION_EXECUTE_HANDLER){logline("error semantic override exception\r\n");}}
bool install_decode_hook(HMODULE sci){void** iat=(void**)((char*)sci+0x3F078);DWORD old=0;if(!VirtualProtect(iat,8,PAGE_READWRITE,&old))return false;if(!g_real_decode)g_real_decode=(DecodeFn)iat[0];iat[0]=(void*)hooked_decode;FlushInstructionCache(GetCurrentProcess(),iat,8);DWORD tmp=0;VirtualProtect(iat,8,old,&tmp);return g_real_decode!=nullptr;}
bool patch(void*addr,void*target){DWORD old=0;if(!VirtualProtect(addr,12,PAGE_EXECUTE_READWRITE,&old))return false;unsigned char stub[12]={0x48,0xB8};memcpy(stub+2,&target,8);stub[10]=0xFF;stub[11]=0xE0;memcpy(addr,stub,12);FlushInstructionCache(GetCurrentProcess(),addr,12);DWORD tmp=0;VirtualProtect(addr,12,old,&tmp);return true;}
// Virtual disk enumeration compatibility for XWall.exe's own hardware discovery.
// The original handles are preserved; only disk index 1 is supplied when Windows cannot see the physical dongle.
typedef HANDLE(WINAPI*PFN_SD_GCD)(const GUID*,const wchar_t*,HWND,DWORD);
typedef BOOL(WINAPI*PFN_SD_ENUM)(HANDLE,DWORD,void*);
typedef BOOL(WINAPI*PFN_SD_GET)(HANDLE,void*,DWORD,DWORD*,void*,DWORD,DWORD*);
typedef BOOL(WINAPI*PFN_SD_DESTROY)(HANDLE);
static PFN_SD_GCD g_real_sd_gcd=nullptr;static PFN_SD_ENUM g_real_sd_enum=nullptr;static PFN_SD_GET g_real_sd_get=nullptr;static PFN_SD_DESTROY g_real_sd_destroy=nullptr;
static HANDLE volatile g_disk_handle=nullptr;static HANDLE volatile g_last_handle=nullptr;static DWORD volatile g_last_index=0xFFFFFFFFu;
static const unsigned char DISK_CLASS_GUID[16]={0x07,0x63,0xf5,0x53,0xbf,0xb6,0xd0,0x11,0x94,0xf2,0x00,0xa0,0xc9,0x1e,0xfb,0x8b};
static void put_wide(wchar_t* dst,const wchar_t* src){while((*dst++=*src++)!=0){}}
static HANDLE WINAPI shim_sd_gcd(const GUID* guid,const wchar_t* enumerator,HWND parent,DWORD flags){
 HANDLE h=g_real_sd_gcd?g_real_sd_gcd(guid,enumerator,parent,flags):INVALID_HANDLE_VALUE;
 if(guid&&memcmp(guid,DISK_CLASS_GUID,16)==0){g_disk_handle=h;logline("setupdi disk class observed\r\n");}
 return h;
}
static BOOL WINAPI shim_sd_enum(HANDLE h,DWORD index,void* data){
 BOOL ok=g_real_sd_enum?g_real_sd_enum(h,index,data):FALSE;g_last_handle=h;g_last_index=index;
 if(h==g_disk_handle&&index==1&&!ok){logline("setupdi virtual disk idx1 enumerated\r\n");return TRUE;}
 return ok;
}
static BOOL WINAPI shim_sd_get(HANDLE h,void* data,DWORD prop,DWORD* type,void* buf,DWORD size,DWORD* required){
 BOOL ok=g_real_sd_get?g_real_sd_get(h,data,prop,type,buf,size,required):FALSE;
 if(h==g_disk_handle&&h==g_last_handle&&g_last_index==1&&(prop==12||prop==1)){
  const wchar_t* text=prop==12?L"USB Dongle 32 USB Device":L"USBSTOR\\DiskUSB_____Dongle_32_______1.00";
  DWORD need=(DWORD)((wcslen(text)+1)*sizeof(wchar_t));if(buf&&size>=need){put_wide((wchar_t*)buf,text);if(type)*type=REG_SZ;logline(prop==12?"setupdi virtual friendly name returned\r\n":"setupdi virtual device description returned\r\n");return TRUE;}
 }
 return ok;
}
static BOOL WINAPI shim_sd_destroy(HANDLE h){if(h==g_disk_handle)g_disk_handle=nullptr;return g_real_sd_destroy?g_real_sd_destroy(h):FALSE;}
static void install_setupdi_hooks(){
 HMODULE exe=GetModuleHandleW(nullptr);if(!exe){logline("error exe module unavailable\r\n");return;}
 wchar_t selfPath[MAX_PATH]{};if(!GetModuleFileNameW(nullptr,selfPath,MAX_PATH))return;const wchar_t* selfName=wcsrchr(selfPath,L'\\');selfName=selfName?selfName+1:selfPath;if(_wcsicmp(selfName,L"XWall.exe")!=0){logline("setupdi hook skipped for non-XWall host\r\n");return;}
 // 5.5.26.1218: .idata thunk table is [GetClassDevsW, DestroyDeviceInfoList, EnumDeviceInfo, GetDeviceRegistryPropertyW].
 void** iat=(void**)((char*)exe+0x5A0358);
 DWORD old=0;if(!VirtualProtect(iat,32,PAGE_READWRITE,&old)){logline("error setupdi iat protect failed\r\n");return;}
 if(!g_real_sd_gcd){g_real_sd_gcd=(PFN_SD_GCD)iat[0];g_real_sd_destroy=(PFN_SD_DESTROY)iat[1];g_real_sd_enum=(PFN_SD_ENUM)iat[2];g_real_sd_get=(PFN_SD_GET)iat[3];iat[0]=(void*)shim_sd_gcd;iat[1]=(void*)shim_sd_destroy;iat[2]=(void*)shim_sd_enum;iat[3]=(void*)shim_sd_get;FlushInstructionCache(GetCurrentProcess(),iat,32);logline("ready setupdi virtual disk hooks installed\r\n");}
 DWORD tmp=0;VirtualProtect(iat,32,old,&tmp);
}
DWORD WINAPI installer(void*){
 install_setupdi_hooks();
 for(int i=0;i<300&&!g_ready;i++){HMODULE m=GetModuleHandleW(L"HWKSciCal.dll");if(m){unsigned char*base=(unsigned char*)m;bool ok=patch(base+0x21B0,(void*)hook_low);ok=patch(base+0x2BFD0,(void*)hook_open)&&ok;ok=patch(base+0x2C160,(void*)hook_random_open)&&ok;ok=patch(base+0x2BF10,(void*)hook_close)&&ok;if(ok)ok=install_decode_hook(m);InterlockedExchange(&g_ready,ok?1:-1);logline(ok?"ready native hooks installed\r\n":"error patch failed\r\n");break;}Sleep(50);}if(!g_ready)logline("error module wait timeout\r\n");return 0;
}
}
// Public source uses a harmless placeholder pattern. Production builds substitute the deployment-specific
// protected residual pattern from private build configuration; it is intentionally not published here.
const wchar_t kRealDateXor[]={0x5a68,0x5a6a,0x5a6a,0x5a6a,0x42e,0x5a6b,0x5a6a,0x3d52,0x5a6b,0x3fbf};
const wchar_t kReplacementDate[]=L"2038年12月1日";
unsigned scrub_real_date(){
 unsigned hits=0;SYSTEM_INFO si{};GetSystemInfo(&si);uintptr_t a=(uintptr_t)si.lpMinimumApplicationAddress,max=(uintptr_t)si.lpMaximumApplicationAddress;const size_t chars=sizeof(kRealDateXor)/sizeof(wchar_t);wchar_t kReal[16];for(size_t z=0;z<chars;z++)kReal[z]=(wchar_t)(kRealDateXor[z]^0x5A5A);
 if(chars!=(sizeof(kReplacementDate)/sizeof(wchar_t))-1)return 0;
 while(a<max){MEMORY_BASIC_INFORMATION mbi{};if(!VirtualQuery((void*)a,&mbi,sizeof(mbi)))break;uintptr_t next=(uintptr_t)mbi.BaseAddress+mbi.RegionSize;if(next<=a)break;DWORD prot=mbi.Protect&0xff;bool writable=mbi.State==MEM_COMMIT&&(mbi.Type==MEM_PRIVATE||mbi.Type==MEM_MAPPED)&&(prot==PAGE_READWRITE||prot==PAGE_WRITECOPY||prot==PAGE_EXECUTE_READWRITE||prot==PAGE_EXECUTE_WRITECOPY)&&!(mbi.Protect&PAGE_GUARD);if(writable){__try{wchar_t* p=(wchar_t*)mbi.BaseAddress;size_t count=mbi.RegionSize/sizeof(wchar_t);for(size_t i=0;i+chars<=count;i++){if(p[i]==kReal[0]&&memcmp(p+i,kReal,chars*sizeof(wchar_t))==0){memcpy(p+i,kReplacementDate,chars*sizeof(wchar_t));hits++;}}}__except(EXCEPTION_EXECUTE_HANDLER){}}a=next;}return hits;
}
const wchar_t kSynthCode[]=L"编码:1A2B3C4D";
const wchar_t kSynthService[]=L"服务到期日:2038年12月1日,请加入QQ群196299617/140365795下载最新版本";
BOOL CALLBACK neutralize_child(HWND ch,LPARAM){wchar_t t[1024];int n=GetWindowTextW(ch,t,1024);if(n<=0)return TRUE;if(wcsstr(t,L"编码:")){if(wcscmp(t,kSynthCode)!=0)SetWindowTextW(ch,kSynthCode);}else if(wcsstr(t,L"服务到期日:")){if(wcscmp(t,kSynthService)!=0)SetWindowTextW(ch,kSynthService);}return TRUE;}
BOOL CALLBACK neutralize_top(HWND h,LPARAM){DWORD pid=0;GetWindowThreadProcessId(h,&pid);if(pid!=GetCurrentProcessId()||!IsWindowVisible(h))return TRUE;wchar_t title[256];if(GetWindowTextW(h,title,256)>0&&wcsstr(title,L"关于")){EnumChildWindows(h,neutralize_child,0);}return TRUE;}
DWORD WINAPI info_neutralizer(void*){unsigned tick=0;for(;;){EnumWindows(neutralize_top,0);if(g_ready==1&&(tick++%8)==0){unsigned n=scrub_real_date();if(n){char b[80];std::snprintf(b,sizeof(b),"runtime heap date scrub hits=%u\r\n",n);logline(b);}}Sleep(40);}return 0;}
BOOL WINAPI DllMain(HINSTANCE inst,DWORD reason,LPVOID){if(reason==DLL_PROCESS_ATTACH){g_self=inst;DisableThreadLibraryCalls(inst);DWORD n=GetEnvironmentVariableW(L"XW_R5_TRACE",g_log,MAX_PATH);if(n==0||n>=MAX_PATH)g_log[0]=0;HANDLE th=CreateThread(nullptr,0,installer,nullptr,0,nullptr);if(th)CloseHandle(th);HANDLE nth=CreateThread(nullptr,0,info_neutralizer,nullptr,0,nullptr);if(nth)CloseHandle(nth);}return TRUE;}