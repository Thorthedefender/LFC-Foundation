package lfc.update;

import java.nio.charset.StandardCharsets;
import java.math.BigInteger;
import java.util.Arrays;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.LinkedHashMap;
import java.util.Map;

/** Independently verify compact signed LFC development-test receipt; never install. */
public final class NativeOffer {
    private static final byte[] DOMAIN="LFC-Ecosystem/native-offer/v1\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] P256_DOMAIN="LFC-Ecosystem/native-offer-p256/v1\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] P256_SPKI={0x30,0x59,0x30,0x13,0x06,0x07,0x2a,(byte)0x86,0x48,(byte)0xce,0x3d,0x02,0x01,0x06,0x08,0x2a,(byte)0x86,0x48,(byte)0xce,0x3d,0x03,0x01,0x07,0x03,0x42,0x00};
    private static final BigInteger ORDER=new BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",16);
    private static final byte[] SPKI={0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00};
    private static final String[] KEYS={"audience","channel","compatibility_sha256","created_epoch","expires_epoch",
        "host_platform","identity","install_allowed","key_id","lane","manifest_sha256","name","platform","profile",
        "release_id","schema_version","sequence","sha256","size","version"};
    private NativeOffer(){}
    private static GeneralSecurityException deny(){return new GeneralSecurityException("Native test update receipt denied");}
    private static String hex(byte[] data){
        StringBuilder out=new StringBuilder(data.length*2);
        for(byte b:data){int n=b&255;out.append("0123456789abcdef".charAt(n>>4)).append("0123456789abcdef".charAt(n&15));}
        return out.toString();
    }
    private static Map<String,String> parse(byte[] bytes)throws GeneralSecurityException{
        // This is only the exact flat canonical receipt grammar, not a generic
        // JSON parser. All strings are ASCII identifiers and no escapes/nesting
        // or unknown/duplicate keys are accepted.
        for(byte b:bytes)if(b<33||b>126)throw deny();
        String raw=new String(bytes,StandardCharsets.US_ASCII);
        if(!raw.startsWith("{")||!raw.endsWith("}"))throw deny();
        String[] parts=raw.substring(1,raw.length()-1).split(",",-1);
        if(parts.length!=KEYS.length)throw deny();
        Map<String,String> data=new LinkedHashMap<>();
        for(int i=0;i<KEYS.length;i++){
            String prefix="\""+KEYS[i]+"\":";
            if(!parts[i].startsWith(prefix))throw deny();
            String item=parts[i].substring(prefix.length());
            if(item.matches("\"[A-Za-z0-9_.-]+\""))item=item.substring(1,item.length()-1);
            else if(!item.matches("0|[1-9][0-9]{0,9}|false"))throw deny();
            // Enforce the exact JSON type for each field, not merely its text.
            boolean numeric=KEYS[i].matches("created_epoch|expires_epoch|schema_version|sequence|size");
            if(numeric&&!parts[i].substring(prefix.length()).matches("0|[1-9][0-9]{0,9}"))throw deny();
            if(!numeric&&!KEYS[i].equals("install_allowed")&&!parts[i].substring(prefix.length()).startsWith("\""))throw deny();
            if(KEYS[i].equals("install_allowed")&&!parts[i].substring(prefix.length()).equals("false"))throw deny();
            data.put(KEYS[i],item);
        }
        return data;
    }
    private static long number(Map<String,String> row,String key){return Long.parseLong(row.get(key));}
    private static int version(String value)throws GeneralSecurityException{
        if(value==null||!value.matches("0\\.1\\.0-dev\\.(0|[1-9][0-9]{0,5})"))throw deny();
        return Integer.parseInt(value.substring(value.lastIndexOf('.')+1));
    }
    public static final class Verified {
        public final String status,version,sha256,name,releaseId,manifestSha256;
        public final long sequence,size,expiresEpoch;
        private Verified(String state,Map<String,String> data){
            status=state;version=data.get("version");sha256=data.get("sha256");name=data.get("name");
            releaseId=data.get("release_id");manifestSha256=data.get("manifest_sha256");
            sequence=number(data,"sequence");size=number(data,"size");expiresEpoch=number(data,"expires_epoch");
        }
        public boolean installAllowed(){return false;}
    }
    /** Caller provides fixed lane/host/channel and trusted previously staged artifact state.
     *  Unsupported platform Ed25519 providers fail closed; no fallback implementation. */
    public static Verified verify(byte[] raw,byte[] signature,byte[] publicKey,String lane,String channel,String host,
                                  String installedVersion,String installedDigest,long minimumSequence,long now)throws GeneralSecurityException{
        if(raw==null||raw.length==0||raw.length>4096||signature==null||signature.length!=64||publicKey==null||publicKey.length!=32)throw deny();
        byte[] encoded=new byte[SPKI.length+32];System.arraycopy(SPKI,0,encoded,0,SPKI.length);System.arraycopy(publicKey,0,encoded,SPKI.length,32);
        Signature verifier=Signature.getInstance("Ed25519");
        verifier.initVerify(KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(encoded)));
        verifier.update(DOMAIN);verifier.update(raw);
        if(!verifier.verify(signature))throw deny();
        return validate(raw,hex(MessageDigest.getInstance("SHA-256").digest(publicKey)),lane,channel,host,installedVersion,installedDigest,minimumSequence,now);
    }
    /** Explicit P-256 companion trust, compatible with older Android JCA.
     *  The host key fingerprint identifies the full Ed25519 manifest signer;
     *  the companion point is independently provisioned. No fallback. */
    public static Verified verifyP256(byte[] raw,byte[] signature,byte[] point,String hostKeyId,String lane,String channel,String host,
                                     String installedVersion,String installedDigest,long minimumSequence,long now)throws GeneralSecurityException{
        if(raw==null||raw.length==0||raw.length>4096||signature==null||signature.length!=64||point==null||point.length!=65||point[0]!=4)throw deny();
        BigInteger r=new BigInteger(1,Arrays.copyOfRange(signature,0,32)),s=new BigInteger(1,Arrays.copyOfRange(signature,32,64));
        if(r.signum()<=0||r.compareTo(ORDER)>=0||s.signum()<=0||s.compareTo(ORDER.shiftRight(1))>0)throw deny();
        byte[] rb=r.toByteArray(),sb=s.toByteArray(),der=new byte[6+rb.length+sb.length];
        int pos=0;der[pos++]=0x30;der[pos++]=(byte)(der.length-2);der[pos++]=0x02;der[pos++]=(byte)rb.length;
        System.arraycopy(rb,0,der,pos,rb.length);pos+=rb.length;der[pos++]=0x02;der[pos++]=(byte)sb.length;System.arraycopy(sb,0,der,pos,sb.length);
        byte[] encoded=new byte[P256_SPKI.length+65];System.arraycopy(P256_SPKI,0,encoded,0,P256_SPKI.length);System.arraycopy(point,0,encoded,P256_SPKI.length,65);
        Signature verifier=Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(encoded)));
        verifier.update(P256_DOMAIN);verifier.update(raw);
        if(!verifier.verify(der))throw deny();
        return validate(raw,hostKeyId,lane,channel,host,installedVersion,installedDigest,minimumSequence,now);
    }
    private static Verified validate(byte[] raw,String hostKeyId,String lane,String channel,String host,
                                     String installedVersion,String installedDigest,long minimumSequence,long now)throws GeneralSecurityException{
        Map<String,String> d=parse(raw);
        String identity,audience,platform,extension;
        if("attendee-staff-android".equals(lane)){identity="lfc.android";audience="attendee-and-staff";platform="android-api26";extension=".apk";}
        else if("owner-android".equals(lane)){identity="lfc.owner.android";audience="owner-only";platform="android-api26";extension=".apk";}
        else if("staff-windows".equals(lane)){identity="lfc-windows-staff";audience="staff-only";platform="windows-x64";extension=".exe";}
        else if("owner-windows".equals(lane)){identity="lfc-owner-windows";audience="owner-only";platform="windows-x64";extension=".exe";}
        else throw deny();
        if(!"1".equals(d.get("schema_version"))||!"test".equals(d.get("profile"))||!"false".equals(d.get("install_allowed"))||
            !lane.equals(d.get("lane"))||!identity.equals(d.get("identity"))||!audience.equals(d.get("audience"))||!platform.equals(d.get("platform"))||
            channel==null||!channel.matches("development-test|bench-fixture-test")||!channel.equals(d.get("channel"))||
            host==null||!host.matches("linux-x86_64-cpython312|linux-armv7-cpython312|linux-aarch64-cpython312|linux-armv7-cpython313")||!host.equals(d.get("host_platform"))||
            hostKeyId==null||!hostKeyId.matches("[a-f0-9]{64}")||!hostKeyId.equals(d.get("key_id"))||
            !d.get("release_id").matches("[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}"))throw deny();
        for(String key:new String[]{"manifest_sha256","compatibility_sha256","sha256"})if(!d.get(key).matches("[a-f0-9]{64}"))throw deny();
        String name=d.get("name");
        if(!name.matches("[A-Za-z0-9][A-Za-z0-9_.-]{0,126}")||!name.endsWith(extension))throw deny();
        long begin=number(d,"created_epoch"),end=number(d,"expires_epoch"),sequence=number(d,"sequence"),size=number(d,"size");
        if(begin<=0||begin>=end||end>4102444800L||end-begin>604800L||now<begin||now>=end||
            sequence<1||sequence>2147483647L||minimumSequence<0||minimumSequence>2147483647L||sequence<minimumSequence||
            size<1||size>67108864L||installedDigest==null||!installedDigest.matches("[a-f0-9]{64}"))throw deny();
        int candidate=version(d.get("version")),installed=version(installedVersion);
        if(candidate<installed||(candidate==installed&&!installedDigest.equals(d.get("sha256"))))throw deny();
        return new Verified(candidate==installed?"current":"update-available-test-only",d);
    }
}
