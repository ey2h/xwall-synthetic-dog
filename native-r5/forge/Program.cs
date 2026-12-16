using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace XwForge;

internal static class Program
{
    const int Iterations = 310000;
    const int BodyLen = 160, SigLen = 512, TokenLen = BodyLen + SigLen;
    static readonly byte[] KekSalt = Encoding.ASCII.GetBytes("XWALL-R6-KDF-SALT|");
    static readonly byte[] PayloadAad = Encoding.ASCII.GetBytes("XWALL-R6-PAYLOAD-GCM-V1");
    sealed class Vault
    {
        public int Version { get; set; } = 1;
        public string PayloadId { get; set; } = "";
        public string PayloadSha256 { get; set; } = "";
        public int PayloadLength { get; set; }
        public string Cek { get; set; } = "";
        public string PrivatePkcs8 { get; set; } = "";
    }
    static byte[] Unhex(string s) => Convert.FromHexString(s.Replace("-", "").Trim());
    static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();
    static byte[] MachineKek(byte[] machine, byte[] licenseId, byte[] payloadId, out byte[] salt){ using var hs=SHA256.Create(); salt=hs.ComputeHash(KekSalt.Concat(licenseId).Concat(payloadId).Concat(machine).ToArray()); return Rfc2898DeriveBytes.Pbkdf2(machine,salt,Iterations,HashAlgorithmName.SHA512,32); } static byte[] WrappedKey(byte[] machineDigest, byte[] cek, byte[] nonce, byte[] aad, byte[] licenseId, byte[] payloadId, out byte[] tag){ var kek=MachineKek(machineDigest,licenseId,payloadId,out _); try{var wrapped=new byte[32];tag=new byte[16];using var g=new AesGcm(kek,16);g.Encrypt(nonce,cek,wrapped,tag,aad);return wrapped;}finally{CryptographicOperations.ZeroMemory(kek);} }
    static byte[] MakeHeader(DateTimeOffset issued, DateTimeOffset notBefore, DateTimeOffset expires, byte[] licenseId, byte[] machineDigest, byte[] nonce, byte[] wrapped, byte[] tag, byte[] payloadId)
    {
        var h = new byte[BodyLen]; Encoding.ASCII.GetBytes("XWL6").CopyTo(h, 0);
        BinaryPrimitives.WriteUInt16LittleEndian(h.AsSpan(4), 2); BinaryPrimitives.WriteUInt16LittleEndian(h.AsSpan(6), 1);
        BinaryPrimitives.WriteInt64LittleEndian(h.AsSpan(8), issued.ToUnixTimeSeconds()); BinaryPrimitives.WriteInt64LittleEndian(h.AsSpan(16), notBefore.ToUnixTimeSeconds()); BinaryPrimitives.WriteInt64LittleEndian(h.AsSpan(24), expires.ToUnixTimeSeconds());
        licenseId.CopyTo(h, 32); machineDigest.CopyTo(h, 48); nonce.CopyTo(h, 80); wrapped.CopyTo(h, 92); tag.CopyTo(h, 124); payloadId.CopyTo(h, 140); return h;
    }
    static byte[] WrapAad(byte[] header) { var a = new byte[68]; header.AsSpan(0, 48).CopyTo(a); header.AsSpan(140, 20).CopyTo(a.AsSpan(48)); return a; }
    static byte[] WrapPublic(RSA rsa)
    {
        var p = rsa.ExportParameters(false); if (p.Exponent is null || p.Modulus is null) throw new Exception("public parameters missing"); int bits = p.Modulus.Length * 8; if (bits != 4096) throw new Exception("expected RSA-4096");
        var o = new byte[24 + p.Exponent.Length + p.Modulus.Length]; using var ms = new MemoryStream(o); using var w = new BinaryWriter(ms, Encoding.UTF8, true);
        w.Write((uint)0x31415352); w.Write((uint)bits); w.Write((uint)p.Exponent.Length); w.Write((uint)p.Modulus.Length); w.Write(0u); w.Write(0u); w.Write(p.Exponent); w.Write(p.Modulus); w.Flush(); return o;
    }
    static string CppBytes(string name, byte[] data)
    {
        var sb = new StringBuilder("static const unsigned char " + name + "[] = {\n"); for (int i = 0; i < data.Length; i++) { if (i % 16 == 0) sb.Append("  "); sb.Append("0x").Append(data[i].ToString("x2")); if (i + 1 < data.Length) sb.Append(','); if (i % 16 == 15 || i == data.Length - 1) sb.Append('\n'); }
        sb.Append("};\n"); return sb.ToString();
    }
    static int Init(string payloadPath, string genDir, string vaultPath)
    {
        var payload = File.ReadAllBytes(payloadPath); if (payload.Length < 1 || payload.Length > 16 * 1024 * 1024) throw new Exception("payload size");
        using var rsa = RSA.Create(4096); var cek = RandomNumberGenerator.GetBytes(32); var nonce = RandomNumberGenerator.GetBytes(12); var tag = new byte[16]; var ct = new byte[payload.Length]; using(var g = new AesGcm(cek,16)) g.Encrypt(nonce, payload, ct, tag, PayloadAad);
        var payloadId = SHA256.HashData(ct)[..16]; var sha = SHA256.HashData(payload); var blob = new byte[12 + 16 + ct.Length]; nonce.CopyTo(blob,0); tag.CopyTo(blob,12); ct.CopyTo(blob,28);
        Directory.CreateDirectory(genDir); File.WriteAllText(Path.Combine(genDir,"payload_blob.inc"), CppBytes("kEncryptedPayload", blob) + "static constexpr unsigned int kEncryptedPayloadLen = " + blob.Length + "u;\n");
        var pub = WrapPublic(rsa); File.WriteAllText(Path.Combine(genDir,"public_key.inc"), CppBytes("kIssuerPublicBlob", pub) + "static constexpr unsigned int kIssuerPublicBlobLen = " + pub.Length + "u;\nstatic const unsigned char kPayloadId[16] = {" + string.Join(",", payloadId.Select(x=>"0x"+x.ToString("x2"))) + "};\n");
        var vault = new Vault { PayloadId=Hex(payloadId), PayloadSha256=Hex(sha), PayloadLength=payload.Length, Cek=Hex(cek), PrivatePkcs8=Convert.ToBase64String(rsa.ExportPkcs8PrivateKey()) }; Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(vaultPath))!); File.WriteAllText(vaultPath, JsonSerializer.Serialize(vault, new JsonSerializerOptions{WriteIndented=true}));
        Console.WriteLine("INIT_OK payload_bytes="+payload.Length+" payload_sha256="+Hex(sha)+" blob_bytes="+blob.Length+" public_blob_bytes="+pub.Length); return 0;
    }
    static int ImportExisting(string keyPath, string payloadPath, string genDir, string vaultPath)
    {
        using var rsa = RSA.Create(); rsa.ImportFromPem(File.ReadAllText(keyPath)); if (rsa.KeySize != 4096) throw new Exception("existing key must be RSA-4096");
        var payload = File.ReadAllBytes(payloadPath); if (payload.Length < 1 || payload.Length > 16 * 1024 * 1024) throw new Exception("payload size");
        var cek = RandomNumberGenerator.GetBytes(32); var nonce = RandomNumberGenerator.GetBytes(12); var tag = new byte[16]; var ct = new byte[payload.Length]; using(var g = new AesGcm(cek,16)) g.Encrypt(nonce, payload, ct, tag, PayloadAad);
        var payloadId = SHA256.HashData(ct)[..16]; var sha = SHA256.HashData(payload); var blob = new byte[28 + ct.Length]; nonce.CopyTo(blob,0); tag.CopyTo(blob,12); ct.CopyTo(blob,28);
        Directory.CreateDirectory(genDir); File.WriteAllText(Path.Combine(genDir,"payload_blob.inc"), CppBytes("kEncryptedPayload", blob) + "static constexpr unsigned int kEncryptedPayloadLen = " + blob.Length + "u;\n");
        var pub = WrapPublic(rsa); File.WriteAllText(Path.Combine(genDir,"public_key.inc"), CppBytes("kIssuerPublicBlob", pub) + "static constexpr unsigned int kIssuerPublicBlobLen = " + pub.Length + "u;\nstatic const unsigned char kPayloadId[16] = {" + string.Join(",", payloadId.Select(x=>"0x"+x.ToString("x2"))) + "};\n");
        var vault = new Vault { PayloadId=Hex(payloadId), PayloadSha256=Hex(sha), PayloadLength=payload.Length, Cek=Hex(cek), PrivatePkcs8="" }; Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(vaultPath))!); File.WriteAllText(vaultPath, JsonSerializer.Serialize(vault, new JsonSerializerOptions{WriteIndented=true}));
        var spki=SHA256.HashData(rsa.ExportSubjectPublicKeyInfo()); Console.WriteLine("IMPORT_OK key_bits="+rsa.KeySize+" spki_sha256="+Hex(spki)+" payload_bytes="+payload.Length+" payload_sha256="+Hex(sha)+" issuer_private_copied=false"); return 0;
    }
    static int Issue(string vaultPath, string machineHex, int days, string outPath, string? externalKeyPem = null)
    {
        var v = JsonSerializer.Deserialize<Vault>(File.ReadAllText(vaultPath)) ?? throw new Exception("vault unreadable"); var machine = Unhex(machineHex); if (machine.Length != 32) throw new Exception("machine digest must be 32 bytes");
        using var rsa = RSA.Create(); if(externalKeyPem!=null){rsa.ImportFromPem(File.ReadAllText(externalKeyPem));}else{if(string.IsNullOrEmpty(v.PrivatePkcs8))throw new Exception("vault has no dev private key; use issue-with-key with existing SMHS private PEM");rsa.ImportPkcs8PrivateKey(Convert.FromBase64String(v.PrivatePkcs8),out int read);if(read<=0)throw new Exception("vault key invalid");} if(rsa.KeySize != 4096) throw new Exception("issuer key must be RSA-4096");
        var now = DateTimeOffset.UtcNow; var nonce = RandomNumberGenerator.GetBytes(12); var licenseId = RandomNumberGenerator.GetBytes(16); var payloadId = Unhex(v.PayloadId);
        var zero = new byte[32]; var expiry = now.AddDays(days); var dummy = MakeHeader(now, now, expiry, licenseId, machine, nonce, zero, new byte[16], payloadId); var aad = WrapAad(dummy); var cek = Unhex(v.Cek); var wrapped = WrappedKey(machine, cek, nonce, aad, licenseId, payloadId, out var tag); var header = MakeHeader(now, now, expiry, licenseId, machine, nonce, wrapped, tag, payloadId); var sig = rsa.SignData(header, HashAlgorithmName.SHA512, RSASignaturePadding.Pss); if (sig.Length != SigLen) throw new Exception("signature length"); var token = new byte[TokenLen]; header.CopyTo(token,0); sig.CopyTo(token,BodyLen); Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outPath))!); File.WriteAllBytes(outPath, token); Console.WriteLine("ISSUE_OK license_id="+Hex(licenseId)+" machine="+Hex(machine)[..12]+"... expires="+now.AddDays(days).ToString("O")+" bytes="+token.Length); return 0;
    }
    static int Main(string[] args)
    {
        try {
            if (args.Length == 4 && args[0] == "init") return Init(args[1], args[2], args[3]);
            if (args.Length == 5 && args[0] == "import-key") return ImportExisting(args[1], args[2], args[3], args[4]);
            if (args.Length == 6 && args[0] == "issue-with-key") return Issue(args[1], args[3], int.Parse(args[4]), args[5], args[2]);
            if (args.Length == 5 && args[0] == "issue") return Issue(args[1], args[2], int.Parse(args[3]), args[4]);
            Console.Error.WriteLine("usage: init <payload> <gen-dir> <dev-vault> | import-key <existing-private.pem> <payload> <gen-dir> <vault> | issue-with-key <vault> <existing-private.pem> <machine-hex> <days> <out-file>"); return 2;
        } catch (Exception e) { Console.Error.WriteLine("FORGE_ERROR " + e.Message); if (Environment.GetEnvironmentVariable("XW_DEBUG") == "1") Console.Error.WriteLine(e.ToString()); return 1; }
    }
}