// v12: launcher-managed network isolation (Windows Firewall COM API + hosts blackhole).
// Included inside the anonymous namespace of xwall_guardian.cpp AFTER the rollback helper block.
// Policy: the launcher is the authority. "禁止" creates enabled Block rules (inbound+outbound, all profiles) for every
// protected executable and writes the managed hosts section. "恢复" removes those rules (including legacy
// XWALL-NETBLOCK / BLOCK-HWK-Out rules) and the managed hosts mappings. Any launch requires the blocked state.
struct FwRuleRec{std::wstring name,app;bool enabled=false;long dir=0;long action=1;long profiles=0;};

bool fwListRules(std::vector<FwRuleRec>& out){
 out.clear();HRESULT hc=CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);bool didInit=(hc==S_OK||hc==S_FALSE);bool ok=false;
 INetFwPolicy2* pol=nullptr;HRESULT hr=CoCreateInstance(__uuidof(NetFwPolicy2),nullptr,CLSCTX_INPROC_SERVER,__uuidof(INetFwPolicy2),(void**)&pol);
 if(SUCCEEDED(hr)&&pol){
  INetFwRules* rules=nullptr;hr=pol->get_Rules(&rules);
  if(SUCCEEDED(hr)&&rules){
   IUnknown* punk=nullptr;hr=rules->get__NewEnum(&punk);
   if(SUCCEEDED(hr)&&punk){
    IEnumVARIANT* en=nullptr;hr=punk->QueryInterface(__uuidof(IEnumVARIANT),(void**)&en);
    if(SUCCEEDED(hr)&&en){
     ok=true;VARIANT v;VariantInit(&v);
     while(en->Next(1,&v,nullptr)==S_OK){
      INetFwRule* rr=nullptr;
      if((v.vt==VT_DISPATCH||v.vt==VT_UNKNOWN)&&v.punkVal)v.punkVal->QueryInterface(__uuidof(INetFwRule),(void**)&rr);
      if(rr){
       FwRuleRec rec;BSTR b=nullptr;
       if(SUCCEEDED(rr->get_Name(&b))&&b){rec.name.assign(b,SysStringLen(b));SysFreeString(b);b=nullptr;}
       if(SUCCEEDED(rr->get_ApplicationName(&b))&&b){rec.app.assign(b,SysStringLen(b));SysFreeString(b);b=nullptr;}
       VARIANT_BOOL enb=VARIANT_FALSE;if(SUCCEEDED(rr->get_Enabled(&enb)))rec.enabled=(enb!=VARIANT_FALSE);
       NET_FW_RULE_DIRECTION dir=NET_FW_RULE_DIR_OUT;if(SUCCEEDED(rr->get_Direction(&dir)))rec.dir=(long)dir;
       NET_FW_ACTION act=NET_FW_ACTION_ALLOW;if(SUCCEEDED(rr->get_Action(&act)))rec.action=(long)act;
       long prof=0;if(SUCCEEDED(rr->get_Profiles(&prof)))rec.profiles=prof;
       out.push_back(rec);rr->Release();
      }
      VariantClear(&v);
     }
     en->Release();
    }
    punk->Release();
   }
   rules->Release();
  }
  pol->Release();
 }
 if(didInit)CoUninitialize();return ok;
}

bool fwPathCovered(const std::vector<FwRuleRec>& rules,const std::wstring& path,long dir){
 for(const auto& r:rules){
  if(!r.enabled||r.dir!=dir||r.action!=(long)NET_FW_ACTION_BLOCK||(r.profiles&7)!=7||r.app.empty())continue;
  if(_wcsicmp(r.app.c_str(),path.c_str())==0)return true;
 }
 return false;
}
bool fwCoverage(const std::vector<FwRuleRec>& rules,const std::wstring& path,bool& in,bool& out){
 in=fwPathCovered(rules,path,(long)NET_FW_RULE_DIR_IN);out=fwPathCovered(rules,path,(long)NET_FW_RULE_DIR_OUT);return in&&out;
}
bool fwAllCovered(const std::vector<std::wstring>& req,const std::vector<FwRuleRec>& rules){
 for(const auto& p:req){bool in=false,out=false;fwCoverage(rules,p,in,out);if(!in||!out)return false;}return true;
}

long g_fwDebugStep=0;HRESULT g_fwDebugHr=S_OK;
bool fwAddRule(const std::wstring& name,const std::wstring& app,long dir){
 HRESULT hc=CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);bool didInit=(hc==S_OK||hc==S_FALSE);bool ok=false;
 INetFwPolicy2* pol=nullptr;HRESULT hr=CoCreateInstance(__uuidof(NetFwPolicy2),nullptr,CLSCTX_INPROC_SERVER,__uuidof(INetFwPolicy2),(void**)&pol);
 if(SUCCEEDED(hr)&&pol){
  INetFwRules* rules=nullptr;hr=pol->get_Rules(&rules);
  if(SUCCEEDED(hr)&&rules){
   INetFwRule* rule=nullptr;hr=CoCreateInstance(__uuidof(NetFwRule),nullptr,CLSCTX_INPROC_SERVER,__uuidof(INetFwRule),(void**)&rule);
   if(SUCCEEDED(hr)&&rule){
    BSTR bn=SysAllocString(name.c_str()),ba=SysAllocString(app.c_str());bool good=(bn&&ba);
    #define FWSTEP(n,call) do{if(good){hr=(call);g_fwDebugStep=(n);g_fwDebugHr=hr;good=SUCCEEDED(hr);}}while(0)
    FWSTEP(1,rule->put_Name(bn));
    FWSTEP(2,rule->put_ApplicationName(ba));
    FWSTEP(3,rule->put_Enabled(VARIANT_TRUE));
    FWSTEP(4,rule->put_Direction((NET_FW_RULE_DIRECTION)dir));
    FWSTEP(5,rule->put_Action(NET_FW_ACTION_BLOCK));
    FWSTEP(6,rule->put_Profiles(NET_FW_PROFILE2_ALL));
    FWSTEP(7,rule->put_Protocol(NET_FW_IP_PROTOCOL_ANY));
    FWSTEP(8,rules->Add(rule));
    #undef FWSTEP
    if(bn)SysFreeString(bn);if(ba)SysFreeString(ba);rule->Release();ok=good;
   }
   rules->Release();
  }
  pol->Release();
 }
 if(didInit)CoUninitialize();return ok;
}
bool fwRemoveRule(const std::wstring& name){
 HRESULT hc=CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);bool didInit=(hc==S_OK||hc==S_FALSE);bool ok=false;
 INetFwPolicy2* pol=nullptr;HRESULT hr=CoCreateInstance(__uuidof(NetFwPolicy2),nullptr,CLSCTX_INPROC_SERVER,__uuidof(INetFwPolicy2),(void**)&pol);
 if(SUCCEEDED(hr)&&pol){
  INetFwRules* rules=nullptr;hr=pol->get_Rules(&rules);
  if(SUCCEEDED(hr)&&rules){BSTR bn=SysAllocString(name.c_str());if(bn){ok=SUCCEEDED(rules->Remove(bn));SysFreeString(bn);}rules->Release();}
  pol->Release();
 }
 if(didInit)CoUninitialize();return ok;
}

bool fwIsExeName(const wchar_t* n){size_t l=wcslen(n);return l>4&&_wcsicmp(n+l-4,L".exe")==0;}
void fwAddPathUnique(std::vector<std::wstring>& v,const std::wstring& p){if(p.empty())return;for(const auto& x:v)if(_wcsicmp(x.c_str(),p.c_str())==0)return;v.push_back(p);}
void fwScanExes(const std::wstring& dir,bool recursive,std::vector<std::wstring>& out){
 std::wstring pat=dir+(recursive?L"\\*":L"\\*.exe");WIN32_FIND_DATAW fd{};HANDLE h=FindFirstFileW(pat.c_str(),&fd);if(h==INVALID_HANDLE_VALUE)return;
 do{
  if(wcscmp(fd.cFileName,L".")==0||wcscmp(fd.cFileName,L"..")==0)continue;
  std::wstring full=dir+L"\\"+fd.cFileName;
  if(fd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY){if(recursive&&!(fd.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))fwScanExes(full,true,out);}
  else if(!recursive||fwIsExeName(fd.cFileName))fwAddPathUnique(out,full);
 }while(FindNextFileW(h,&fd));FindClose(h);
}
std::wstring fwSelfPath(){wchar_t b[32768];DWORD n=GetEnvironmentVariableW(L"XWALL_PACKED_HOST_V1",b,32768);if(!n||n>=32768)n=GetModuleFileNameW(nullptr,b,32768);return (n&&n<32768)?std::wstring(b,n):L"";}
std::vector<std::wstring> fwRequiredForOrig(const std::wstring& origDir){
 std::vector<std::wstring> v;fwAddPathUnique(v,fwSelfPath());
 std::wstring ed=rbExeDir();
 if(!ed.empty()){const wchar_t* sibs[]={L"xwall-guardian.exe",L"XwKeygenGui.exe",L"XwForge.exe"};for(const wchar_t* s:sibs){std::wstring p=ed+L"\\"+s;if(rbIsFile(p))fwAddPathUnique(v,p);}}
 if(!origDir.empty())fwScanExes(origDir,true,v);
 std::wstring la=rbLocalAppData();if(!la.empty()){std::wstring up=la+L"\\HWKSoft\\XWall\\HWKAutoUpdate.exe";if(rbIsFile(up))fwAddPathUnique(v,up);}
 return v;
}
std::wstring fwDefaultOrigDir(){
 wchar_t buf[32768];DWORD sz=sizeof(buf);
 if(RegGetValueW(HKEY_CURRENT_USER,L"Software\\XWallNativeR5",L"OriginalDir",RRF_RT_REG_SZ,nullptr,nullptr,&sz)==ERROR_SUCCESS&&sz>2&&sz<sizeof(buf)){buf[sizeof(buf)/sizeof(wchar_t)-1]=0;std::wstring d(buf);if(!d.empty()&&d.back()==L'\\')d.pop_back();if(!d.empty())return d;}
 return L"C:\\Program Files\\HWKSoft\\XWall";
}

const char* const kFwHostDomains[]={"www.hwksoft.com","hwksoft.com","hwksoft.net","update.hwksoft.com","ms5731009.xincache2.cn","xincache2.cn"};
const size_t kFwHostDomainCount=sizeof(kFwHostDomains)/sizeof(kFwHostDomains[0]);
std::wstring fwHostsPath(){wchar_t sys[MAX_PATH];UINT n=GetSystemDirectoryW(sys,MAX_PATH);if(!n||n>=MAX_PATH)return L"";return std::wstring(sys,n)+L"\\drivers\\etc\\hosts";}
std::string fwTrimAscii(const std::string& s){size_t a=0,b=s.size();while(a<b&&(s[a]==' '||s[a]=='\t'||s[a]=='\r'))a++;while(b>a&&(s[b-1]==' '||s[b-1]=='\t'||s[b-1]=='\r'))b--;return s.substr(a,b-a);}
std::string fwLowerAscii(std::string s){for(char& c:s)if(c>='A'&&c<='Z')c=(char)(c-'A'+'a');return s;}
bool fwHostsIsManaged(const std::string& trimmedLower){
 if(trimmedLower.rfind("127.0.0.1",0)==0||trimmedLower.rfind("0.0.0.0",0)==0){for(size_t i=0;i<kFwHostDomainCount;i++)if(trimmedLower.find(kFwHostDomains[i])!=std::string::npos)return true;}
 return false;
}
bool fwHostsBlocked(){
 std::wstring path=fwHostsPath();if(path.empty())return false;std::vector<unsigned char> data;if(!rbReadFile(path,data))return false;
 std::string raw(data.begin(),data.end());bool found[8]={false};size_t start=0;
 while(start<=raw.size()){
  size_t pos=raw.find('\n',start);std::string line=(pos==std::string::npos)?raw.substr(start):raw.substr(start,pos-start);if(!line.empty()&&line.back()=='\r')line.pop_back();
  std::string l=fwLowerAscii(fwTrimAscii(line));
  if(l.rfind("127.0.0.1",0)==0||l.rfind("0.0.0.0",0)==0){for(size_t i=0;i<kFwHostDomainCount;i++)if(l.find(kFwHostDomains[i])!=std::string::npos)found[i]=true;}
  if(pos==std::string::npos)break;start=pos+1;
 }
 for(size_t i=0;i<kFwHostDomainCount;i++)if(!found[i])return false;return true;
}
bool fwHostsSet(bool block){
 std::wstring path=fwHostsPath();if(path.empty())return false;std::vector<unsigned char> data;std::string raw;
 if(rbReadFile(path,data))raw.assign(data.begin(),data.end());
 std::vector<std::string> keep;bool inOurs=false;size_t start=0;
 while(start<=raw.size()){
  size_t pos=raw.find('\n',start);std::string line=(pos==std::string::npos)?raw.substr(start):raw.substr(start,pos-start);if(!line.empty()&&line.back()=='\r')line.pop_back();
  std::string t=fwTrimAscii(line);
  if(t=="# === XWALL-GUARD-NETBLOCK begin ==="){inOurs=true;if(pos==std::string::npos)break;start=pos+1;continue;}
  if(t=="# === XWALL-GUARD-NETBLOCK end ==="){inOurs=false;if(pos==std::string::npos)break;start=pos+1;continue;}
  if(!inOurs&&!fwHostsIsManaged(fwLowerAscii(t)))keep.push_back(line);
  if(pos==std::string::npos)break;start=pos+1;
 }
 while(!keep.empty()&&keep.back().empty())keep.pop_back();
 std::string out;for(size_t i=0;i<keep.size();i++){if(i)out+="\r\n";out+=keep[i];}
 if(!out.empty())out+="\r\n";
 if(block){
  out+="# === XWALL-GUARD-NETBLOCK begin ===\r\n";
  for(size_t i=0;i<kFwHostDomainCount;i++){out+="127.0.0.1 ";out+=kFwHostDomains[i];out+="\r\n";}
  out+="# === XWALL-GUARD-NETBLOCK end ===\r\n";
 }
 HANDLE h=CreateFileW(path.c_str(),GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);if(h==INVALID_HANDLE_VALUE)return false;
 SetFilePointer(h,0,nullptr,FILE_BEGIN);SetEndOfFile(h);DWORD wr=0;BOOL w=WriteFile(h,out.data(),(DWORD)out.size(),&wr,nullptr)&&wr==out.size();FlushFileBuffers(h);CloseHandle(h);
 if(w){HMODULE dns=LoadLibraryW(L"dnsapi.dll");if(dns){typedef BOOL(WINAPI*PFN_FLUSH)();PFN_FLUSH f=(PFN_FLUSH)GetProcAddress(dns,"DnsFlushResolverCache");if(f)f();FreeLibrary(dns);}}
 return w==TRUE;
}

bool fwNetworkBlocked(const std::wstring& origDir){
 std::vector<FwRuleRec> rules;if(!fwListRules(rules))return false;std::vector<std::wstring> req=fwRequiredForOrig(origDir);if(!fwAllCovered(req,rules))return false;return fwHostsBlocked();
}
bool fwTargetBlocked(const std::wstring& targetExe){
 if(targetExe.empty()||!fwHostsBlocked())return false;std::vector<FwRuleRec> rules;if(!fwListRules(rules))return false;bool in=false,out=false;fwCoverage(rules,targetExe,in,out);return in&&out;
}
bool fwBlockNetwork(const std::wstring& origDir,int* added,int* cleanedOld){
 if(added)*added=0;if(cleanedOld)*cleanedOld=0;
 std::vector<FwRuleRec> rules;if(!fwListRules(rules))return false;
 int cleaned=0;for(const auto& r:rules){if(r.name.rfind(L"XWALL-GUARD-BLOCK-",0)==0){if(fwRemoveRule(r.name))cleaned++;}}
 if(cleanedOld)*cleanedOld=cleaned;
 if(!fwListRules(rules))return false;
 std::vector<std::wstring> req=fwRequiredForOrig(origDir);int a=0;bool ok=true;
 for(size_t i=0;i<req.size();i++){
  bool in=false,out=false;fwCoverage(rules,req[i],in,out);wchar_t nm[80];
  if(!in){swprintf(nm,80,L"XWALL-GUARD-BLOCK-IN-%03u",(unsigned)i);if(fwAddRule(nm,req[i],(long)NET_FW_RULE_DIR_IN))a++;else ok=false;}
  if(!out){swprintf(nm,80,L"XWALL-GUARD-BLOCK-OUT-%03u",(unsigned)i);if(fwAddRule(nm,req[i],(long)NET_FW_RULE_DIR_OUT))a++;else ok=false;}
 }
 if(added)*added=a;
 bool hostsOk=fwHostsSet(true);if(!hostsOk)ok=false;
 if(!fwListRules(rules))return false;if(!fwAllCovered(req,rules))return false;if(!fwHostsBlocked())return false;
 return ok;
}
bool fwRestoreNetwork(int* removed){
 if(removed)*removed=0;int cnt=0;bool ok=true;std::vector<FwRuleRec> rules;if(!fwListRules(rules))return false;
 for(const auto& r:rules){
  bool mine=r.name.rfind(L"XWALL-GUARD-BLOCK-",0)==0||r.name.rfind(L"XWALL-NETBLOCK",0)==0||r.name.rfind(L"BLOCK-HWK-Out:",0)==0;
  if(mine){if(fwRemoveRule(r.name))cnt++;else ok=false;}
 }
 if(removed)*removed=cnt;if(!fwHostsSet(false))ok=false;return ok;
}
