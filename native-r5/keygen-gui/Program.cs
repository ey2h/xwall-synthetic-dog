using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Buffers.Binary;
using System.Drawing.Drawing2D;
using System.Text.RegularExpressions;

namespace XwKeygenGui;

internal sealed class MainForm : Form
{
    readonly TextBox machine=new(), vault=new(), key=new(), output=new(), status=new();
    readonly NumericUpDown days=new();
    readonly Button issue=new();
    static Color Navy=Color.FromArgb(18,45,75), Blue=Color.FromArgb(19,103,192), Teal=Color.FromArgb(10,133,136), Canvas=Color.FromArgb(244,247,251);
    const int Iterations=310000,BodyLen=160,SigLen=512,TokenLen=672;
    static readonly byte[] KdfLabel=Encoding.ASCII.GetBytes("XWALL-R6-KDF-SALT|");
    sealed class Vault{public string PayloadId{get;set;}="";public string PayloadSha256{get;set;}="";public int PayloadLength{get;set;}public string Cek{get;set;}="";public string PrivatePkcs8{get;set;}="";}
    static byte[] Unhex(string s){s=s.Replace("-","").Trim();if(s.Length%2!=0)throw new Exception("十六进制长度无效");return Convert.FromHexString(s);}
    static string Hex(byte[] b)=>Convert.ToHexString(b).ToLowerInvariant();
    static byte[] MakeHeader(DateTimeOffset issued,DateTimeOffset notBefore,DateTimeOffset expires,byte[] licenseId,byte[] machine,byte[] nonce,byte[] wrapped,byte[] tag,byte[] payloadId){var h=new byte[BodyLen];Encoding.ASCII.GetBytes("XWL6").CopyTo(h,0);BinaryPrimitives.WriteUInt16LittleEndian(h.AsSpan(4),2);BinaryPrimitives.WriteUInt16LittleEndian(h.AsSpan(6),1);BinaryPrimitives.WriteInt64LittleEndian(h.AsSpan(8),issued.ToUnixTimeSeconds());BinaryPrimitives.WriteInt64LittleEndian(h.AsSpan(16),notBefore.ToUnixTimeSeconds());BinaryPrimitives.WriteInt64LittleEndian(h.AsSpan(24),expires.ToUnixTimeSeconds());licenseId.CopyTo(h,32);machine.CopyTo(h,48);nonce.CopyTo(h,80);wrapped.CopyTo(h,92);tag.CopyTo(h,124);payloadId.CopyTo(h,140);return h;}
    static byte[] WrapAad(byte[] header){var a=new byte[68];header.AsSpan(0,48).CopyTo(a);header.AsSpan(140,20).CopyTo(a.AsSpan(48));return a;}
    static string IssueDirect(string vaultPath,string keyPath,string machineHex,int days,string outPath){var v=JsonSerializer.Deserialize<Vault>(File.ReadAllText(vaultPath))??throw new Exception("vault 无法解析");if(!string.IsNullOrWhiteSpace(v.PrivatePkcs8))throw new Exception("vault 含内嵌私钥，本工具要求使用外部私钥");var payloadId=Unhex(v.PayloadId);var machine=Unhex(machineHex);if(payloadId.Length!=16||machine.Length!=32)throw new Exception("vault载荷ID或机器码长度错误");if(!string.IsNullOrWhiteSpace(v.PayloadSha256)&&(v.PayloadSha256.Length!=64||Unhex(v.PayloadSha256).Length!=32))throw new Exception("vault载荷哈希无效");if(v.PayloadLength<=0)throw new Exception("vault载荷长度无效");var cek=Unhex(v.Cek);if(cek.Length!=32)throw new Exception("vault CEK长度无效");if(days<1||days>36500)throw new Exception("有效期范围1至36500天");if(File.Exists(outPath))throw new Exception("输出文件已存在，请更换路径以免覆盖");byte[]? zero=null,wrapped=null,tag=null,token=null,sig=null;try{using var rsa=RSA.Create();rsa.ImportFromPem(File.ReadAllText(keyPath));if(rsa.KeySize!=4096)throw new Exception("发行私钥必须为 RSA-4096");var now=DateTimeOffset.UtcNow;var expiry=now.AddDays(days);var nonce=RandomNumberGenerator.GetBytes(12);var licenseId=RandomNumberGenerator.GetBytes(16);zero=new byte[32];var dummy=MakeHeader(now,now,expiry,licenseId,machine,nonce,zero,new byte[16],payloadId);var aad=WrapAad(dummy);var salt=SHA256.HashData(KdfLabel.Concat(licenseId).Concat(payloadId).Concat(machine).ToArray());var kek=Rfc2898DeriveBytes.Pbkdf2(machine,salt,Iterations,HashAlgorithmName.SHA512,32);wrapped=new byte[32];tag=new byte[16];try{using var aes=new AesGcm(kek,16);aes.Encrypt(nonce,cek,wrapped,tag,aad);}finally{CryptographicOperations.ZeroMemory(kek);}var header=MakeHeader(now,now,expiry,licenseId,machine,nonce,wrapped,tag,payloadId);sig=rsa.SignData(header,HashAlgorithmName.SHA512,RSASignaturePadding.Pss);if(sig.Length!=SigLen)throw new Exception("签名长度错误");token=new byte[TokenLen];header.CopyTo(token,0);sig.CopyTo(token,BodyLen);Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outPath))!);using(var fs=new FileStream(outPath,FileMode.CreateNew,FileAccess.Write,FileShare.None))fs.Write(token);return "ISSUE_OK license_id="+Hex(licenseId)+" machine="+machineHex[..12]+"... expires="+expiry.ToString("O")+" bytes="+token.Length;}finally{if(cek!=null)CryptographicOperations.ZeroMemory(cek);if(zero!=null)CryptographicOperations.ZeroMemory(zero);if(wrapped!=null)CryptographicOperations.ZeroMemory(wrapped);if(sig!=null)CryptographicOperations.ZeroMemory(sig);}}
    public MainForm(string[] init)
    {
        Text="XWALL 授权算号器 · 5.5.26.1218";ClientSize=new Size(660,524);StartPosition=FormStartPosition.CenterScreen;BackColor=Canvas;Font=new Font("Microsoft YaHei UI",9f);FormBorderStyle=FormBorderStyle.FixedSingle;MaximizeBox=false;AutoScaleMode=AutoScaleMode.Dpi;
        try{Icon=Icon.ExtractAssociatedIcon(Application.ExecutablePath);}catch{}
        string byExe=AppContext.BaseDirectory;
        string siblingVault=Path.Combine(byExe,"vault.json");
        string siblingKey=Path.Combine(byExe,"issuer-rsa4096-private.pem");
        if(init.Length>0)vault.Text=init[0];else if(File.Exists(siblingVault))vault.Text=siblingVault;
        if(init.Length>1)key.Text=init[1];else if(File.Exists(siblingKey))key.Text=siblingKey;
        var logo=new PictureBox{Bounds=new Rectangle(40,22,48,48),SizeMode=PictureBoxSizeMode.Zoom,Image=Icon?.ToBitmap()};Controls.Add(logo);
        Add(new Label{Text="XWALL 授权算号器",Font=new Font("Microsoft YaHei UI",20f,FontStyle.Bold),ForeColor=Navy,Bounds=new Rectangle(104,18,520,40),AutoSize=false});
        Add(new Label{Text="发行方专用 · 为本机之外的目标机器签发生产许可证",ForeColor=Color.FromArgb(86,102,122),Bounds=new Rectangle(106,58,520,24),Font=new Font("Microsoft YaHei UI",9.5f)});
        AddLabel("目标机器码（64位十六进制）",98);machine.Multiline=true;machine.Font=new Font("Consolas",10.5f);machine.Bounds=new Rectangle(46,126,568,44);machine.MaxLength=128;Add(machine);
        AddLabel("有效期（天）",181,46);days.Minimum=1;days.Maximum=36500;days.Value=365;days.Font=new Font("Microsoft YaHei UI",9.5f);days.Bounds=new Rectangle(46,205,132,30);Add(days);
        AddLabel("签发仓库 vault.json（本机机密）",181,206);vault.Font=new Font("Microsoft YaHei UI",9f);vault.Bounds=new Rectangle(206,205,340,30);Add(vault);Add(BrowseButton(556,205,58,vault,"vault|*.json|所有文件|*.*")); 
        AddLabel("外部发行私钥 PEM（仅本机读取，不写入成品）",250);key.Font=new Font("Microsoft YaHei UI",9f);key.Bounds=new Rectangle(46,274,508,30);Add(key);Add(BrowseButton(556,274,58,key,"私钥|*.pem|所有文件|*.*"));
        AddLabel("输出许可证文件 (*.xwlic)",319);output.Font=new Font("Microsoft YaHei UI",9f);output.Bounds=new Rectangle(46,343,508,30);Add(output);Add(BrowseButton(556,343,58,output,"XWALL 许可证|*.xwlic"));
        issue.Text="生成目标机器专属许可证";issue.Bounds=new Rectangle(46,391,568,46);issue.FlatStyle=FlatStyle.Flat;issue.FlatAppearance.BorderSize=0;issue.BackColor=Blue;issue.ForeColor=Color.White;issue.Font=new Font("Microsoft YaHei UI",11.5f,FontStyle.Bold);issue.Cursor=Cursors.Hand;issue.Click+=Issue_Click;Add(issue);
        status.Multiline=true;status.ReadOnly=true;status.BorderStyle=BorderStyle.FixedSingle;status.BackColor=Color.White;status.ForeColor=Color.FromArgb(71,85,105);status.Font=new Font("Microsoft YaHei UI",9f);status.Bounds=new Rectangle(38,450,584,54);status.Text=(!string.IsNullOrEmpty(vault.Text)&&!string.IsNullOrEmpty(key.Text))?"已自动加载同目录签发材料。请填写目标机器码后生成许可证。":"请填写目标机器码并选择签发凭据。私钥与 vault 只在本机使用。";Add(status);
        if(string.IsNullOrEmpty(output.Text))output.Text=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),"XWALL-license-"+DateTime.Now.ToString("yyyyMMdd-HHmmss")+".xwlic");
    }
    void Add(Control c)=>Controls.Add(c);void AddLabel(string t,int y,int x=64)=>Controls.Add(new Label{Text=t,ForeColor=Navy,Bounds=new Rectangle(x,y,610,24),Font=new Font("Microsoft YaHei UI",9.5f,FontStyle.Bold)});
    Button BrowseButton(int x,int y,int w,TextBox target,string filter){var b=new Button{Text="选择...",Bounds=new Rectangle(x,y,w,30),FlatStyle=FlatStyle.Flat,BackColor=Color.White,ForeColor=Blue,Cursor=Cursors.Hand,Font=new Font("Microsoft YaHei UI",8.5f)};b.FlatAppearance.BorderColor=Color.FromArgb(180,197,217);b.Click+=(_,_)=>{if(filter.StartsWith("XWALL 许可证")){using var d=new SaveFileDialog{Filter=filter,FileName="machine-license.xwlic",OverwritePrompt=true};if(d.ShowDialog()==DialogResult.OK)target.Text=d.FileName;}else{using var d=new OpenFileDialog{Filter=filter};if(d.ShowDialog()==DialogResult.OK)target.Text=d.FileName;}};return b;}
    void Issue_Click(object? s,EventArgs e)
    {
        string m=machine.Text.Trim().Replace(" ","").Replace("-","").Replace("\r","").Replace("\n","");if(!Regex.IsMatch(m,"^[0-9a-fA-F]{64}$")){Msg("目标机器码应为64位十六进制字符。",true);return;}if(!File.Exists(vault.Text)){Msg("找不到签发仓库 vault.json。",true);return;}if(!File.Exists(key.Text)){Msg("找不到外部发行私钥 PEM。",true);return;}string outp=output.Text.Trim();if(string.IsNullOrEmpty(outp)){Msg("请选择许可证输出文件。",true);return;}if(Path.GetFullPath(outp).Equals(Path.GetFullPath(vault.Text),StringComparison.OrdinalIgnoreCase)){Msg("输出路径不能覆盖 vault。",true);return;}
        issue.Enabled=false;status.ForeColor=Blue;status.Text="正在本机内存中使用发行私钥签发，请稍候 ...";Application.DoEvents();
        try{string so=IssueDirect(vault.Text,key.Text,m.ToLowerInvariant(),(int)days.Value,outp);status.ForeColor=Teal;status.Text="签发成功 · "+outp+"\n"+so;MessageBox.Show(this,"许可证已签发成功。\n\n"+so+"\n\n输出："+outp+"\n只把此 .xwlic 与最终启动器 exe 交给目标机器，并放在同一目录。","XWALL 授权算号器",MessageBoxButtons.OK,MessageBoxIcon.Information);}catch(Exception ex){Msg("签发失败："+ex.Message,true);}finally{issue.Enabled=true;}
    }
    void Msg(string t,bool err){status.ForeColor=err?Color.Firebrick:Teal;status.Text=t;MessageBox.Show(this,t,"XWALL 授权算号器",MessageBoxButtons.OK,err?MessageBoxIcon.Error:MessageBoxIcon.Information);}
    [STAThread] static void Main(string[] args){Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);Application.Run(new MainForm(args));}
}