// Fresh R5 native hook engine. Built independently from the verified Frida prototype behavior.
#define NOMINMAX
#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
namespace {
HMODULE g_self=nullptr;wchar_t g_log[MAX_PATH]={};volatile LONG g_logged=0;volatile LONG g_ready=0;
void logline(const char* s){if(!g_log[0])return;HANDLE h=CreateFileW(g_log,FILE_APPEND_DATA,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);if(h!=INVALID_HANDLE_VALUE){DWORD n=(DWORD)strlen(s);DWORD w=0;WriteFile(h,s,n,&w,nullptr);CloseHandle(h);}}
const unsigned char ID_BLOCK[16]={0xfd,0x2a,0x5c,0x56,0xf6,0x7a,0xbb,0x57,0xfd,0x2a,0x5c,0x56,0x31,0x31,0x31,0x30};
const unsigned char KEY_BLOCK[8]={0x56,0x00,0x02,0x00,0x28,0x22,0xf8,0x01};
const unsigned char LICENSE_RESPONSE[40]={0xa0,0xa4,0x22,0x48,0xd4,0x2e,0x81,0x6f,0x2e,0xef,0x77,0xd7,0xff,0x7e,0x65,0x40,0xc4,0xd9,0xbe,0xa2,0x83,0x9a,0x30,0xe7,0xbc,0xe3,0x2d,0xc4,0xa2,0xe2,0xe9,0xf1,0x39,0x48,0x00,0x60,0x2f,0xe4,0x22,0x84};
const unsigned char NEXT_RESPONSE[32]={0x1a,0xde,0x3b,0x6e,0x8c,0x9e,0x7b,0x8f,0x09,0xa5,0xf8,0x2f,0x63,0x6a,0x4f,0x57,0xa5,0x11,0x0c,0x08,0x7c,0xbd,0x9c,0x59,0x9a,0x13,0x9c,0xe8,0xf6,0xf5,0x31,0x6b};
inline void w16(unsigned char*p,uint16_t v){p[0]=(unsigned char)v;p[1]=(unsigned char)(v>>8);}
void answer(unsigned char*buf,const unsigned char*p,size_t n){w16(buf,(uint16_t)n);if(n)memcpy(buf+2,p,n);}
uint32_t rd32(const unsigned char*p){uint32_t v;memcpy(&v,p,4);return v;}
uint32_t bswap32(uint32_t x){return (x>>24)|((x>>8)&0xff00)|((x<<8)&0xff0000)|(x<<24);}
void randomForTick(uint32_t t,unsigned char out[32]){uint32_t s=t;for(int i=0;i<4;i++){s=s*214013u+2531011u;uint32_t v=(s>>16)&0x7fff;out[i*8]=0;out[i*8+1]=0;out[i*8+2]=(unsigned char)(v>>8);out[i*8+3]=(unsigned char)v;out[i*8+4]=0x30;out[i*8+5]=0x30;out[i*8+6]=0x31;out[i*8+7]=0x46;}}
int hook_low(int,uint32_t cmd,unsigned char*buf){
 char line[160];if(!buf){logline("error null_buffer\r\n");return (int)0xA010000A;}
 if(cmd==0xFF1C00){memcpy(buf,ID_BLOCK,16);logline("low identity16\r\n");return 0;}
 if(cmd==0xFF1A00){memcpy(buf,KEY_BLOCK,8);logline("low key8\r\n");return 0;}
 if(cmd==0x03000000){uint16_t sub=0;memcpy(&sub,buf,2);if(sub==0x1632){answer(buf,LICENSE_RESPONSE,40);logline("low 0x3000000 0x1632\r\n");return 0;}if(sub==0x1620){answer(buf,NEXT_RESPONSE,32);logline("low 0x3000000 0x1620\r\n");return 0;}if(sub==0x1636){uint32_t tick=bswap32(rd32(buf+4));unsigned char payload[32];randomForTick(tick,payload);answer(buf,payload,32);std::snprintf(line,sizeof(line),"low 0x3000000 0x1636 tick=%u\r\n",tick);logline(line);return 0;}if(sub==0x1626){double x=0,y=0;memcpy(&x,buf+4,8);y=x*3.14159265358979323846/180.0;w16(buf,8);memcpy(buf+2,&y,8);logline("low 0x3000000 0x1626\r\n");return 0;}if(sub==0x1628){double a=0,b=0;memcpy(&a,buf+4,8);memcpy(&b,buf+12,8);int ok=b>=a?1:0;w16(buf,1);buf[2]=(unsigned char)ok;std::snprintf(line,sizeof(line),"low 0x3000000 0x1628 result=%d\r\n",ok);logline(line);return 0;}std::snprintf(line,sizeof(line),"error unknown_subtype=0x%04x\r\n",(unsigned)sub);logline(line);w16(buf,0);return (int)0xA010000A;}
 std::snprintf(line,sizeof(line),"error unknown_cmd=0x%08x\r\n",cmd);logline(line);return (int)0xA010000A;
}
int hook_open(void*self){if(!self)return -1;*reinterpret_cast<int*>((char*)self+72)=0;*reinterpret_cast<volatile unsigned char*>((char*)self+76)=1;logline("DoOpen ok\r\n");return 0;}
int hook_random_open(void*){logline("DoRandomOpen ok\r\n");return 0;}
void hook_close(void*self){if(self){*reinterpret_cast<int*>((char*)self+72)=-1;*reinterpret_cast<volatile unsigned char*>((char*)self+76)=0;}logline("DoClose ok\r\n");}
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
 void** iat=(void**)((char*)exe+0x57FDB8);
 DWORD old=0;if(!VirtualProtect(iat,32,PAGE_READWRITE,&old)){logline("error setupdi iat protect failed\r\n");return;}
 if(!g_real_sd_gcd){g_real_sd_gcd=(PFN_SD_GCD)iat[0];g_real_sd_enum=(PFN_SD_ENUM)iat[1];g_real_sd_destroy=(PFN_SD_DESTROY)iat[2];g_real_sd_get=(PFN_SD_GET)iat[3];iat[0]=(void*)shim_sd_gcd;iat[1]=(void*)shim_sd_enum;iat[2]=(void*)shim_sd_destroy;iat[3]=(void*)shim_sd_get;FlushInstructionCache(GetCurrentProcess(),iat,32);logline("ready setupdi virtual disk hooks installed\r\n");}
 DWORD tmp=0;VirtualProtect(iat,32,old,&tmp);
}
DWORD WINAPI installer(void*){
 install_setupdi_hooks();
 for(int i=0;i<300&&!g_ready;i++){HMODULE m=GetModuleHandleW(L"HWKSciCal.dll");if(m){unsigned char*base=(unsigned char*)m;bool ok=patch(base+0x21B0,(void*)hook_low);ok=patch(base+0x2BFD0,(void*)hook_open)&&ok;ok=patch(base+0x2C160,(void*)hook_random_open)&&ok;ok=patch(base+0x2BF10,(void*)hook_close)&&ok;InterlockedExchange(&g_ready,ok?1:-1);logline(ok?"ready native hooks installed\r\n":"error patch failed\r\n");break;}Sleep(50);}if(!g_ready)logline("error module wait timeout\r\n");return 0;
}
}
BOOL WINAPI DllMain(HINSTANCE inst,DWORD reason,LPVOID){if(reason==DLL_PROCESS_ATTACH){g_self=inst;DisableThreadLibraryCalls(inst);DWORD n=GetEnvironmentVariableW(L"XW_R5_TRACE",g_log,MAX_PATH);if(n==0||n>=MAX_PATH)g_log[0]=0;HANDLE th=CreateThread(nullptr,0,installer,nullptr,0,nullptr);if(th)CloseHandle(th);}return TRUE;}