package lfc.bench;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.Collection;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Public, signed, short-lived native TEST enrollment instructions only. */
public final class BenchProfile {
    private static final byte[] DOMAIN="LFC-Native-Bench-Profile/v1\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] UPDATE_DOMAIN="LFC-Native-Bench-Profile/v2\0".getBytes(StandardCharsets.US_ASCII);
    private static final String[] ENVELOPE={"cert","payload","signature"};
    private static final String[] FIELDS={"audience","badge_key","ca_sha256","device","event","expires_epoch","fixture_epoch","host","issued_epoch","org",
            "port_attendee","port_console","port_logistics","port_offline","port_owner","port_staff_public","port_website_public","profile","schema_version"};
    private static final String[] UPDATE_FIELDS={"audience","badge_key","ca_sha256","device","event","expires_epoch","fixture_epoch","host","issued_epoch","org",
            "port_attendee","port_console","port_logistics","port_offline","port_owner","port_staff_public","port_update","port_website_public","profile","schema_version",
            "update_channel","update_host_key_id","update_host_platform","update_manifest_sha256","update_public_point","update_release_id","update_sequence"};
    private static final String[] PORTS={"port_attendee","port_console","port_logistics","port_offline","port_owner","port_staff_public","port_website_public"};
    private final Map<String,String> row;
    private final byte[] certificate;
    private BenchProfile(Map<String,String> row,byte[] certificate){this.row=row;this.certificate=certificate.clone();}
    private static GeneralSecurityException deny(){return new GeneralSecurityException("Synthetic LAN profile denied");}
    private static Map<String,String> parse(byte[] raw,String[] fields,boolean envelope)throws GeneralSecurityException{
        if(raw==null||raw.length<2||raw.length>(envelope?16384:4096))throw deny();
        for(byte b:raw)if(b<33||b>126)throw deny();
        String s=new String(raw,StandardCharsets.US_ASCII);
        if(!s.startsWith("{")||!s.endsWith("}"))throw deny();
        String[] items=s.substring(1,s.length()-1).split(",",-1);
        if(items.length!=fields.length)throw deny();
        Map<String,String> out=new LinkedHashMap<>();
        for(int i=0;i<fields.length;i++){
            String k=fields[i],prefix="\""+k+"\":";
            if(!items[i].startsWith(prefix))throw deny();
            String v=items[i].substring(prefix.length());
            boolean number=!envelope&&(k.startsWith("port_")||k.endsWith("_epoch")||k.equals("schema_version")||k.equals("update_sequence"));
            if(number){if(!v.matches("0|[1-9][0-9]{0,9}"))throw deny();}
            else{
                if(!v.matches(envelope?"\"[A-Za-z0-9+/=]+\"":"\"[A-Za-z0-9_.-]+\""))throw deny();
                v=v.substring(1,v.length()-1);
            }
            out.put(k,v);
        }
        return out;
    }
    private static byte[] decode(String s,int maximum)throws GeneralSecurityException{
        if(s.length()>4*((maximum+2)/3))throw deny();
        try{byte[] b=Base64.getDecoder().decode(s);
            if(b.length==0||b.length>maximum||!Base64.getEncoder().encodeToString(b).equals(s))throw deny();return b;}
        catch(IllegalArgumentException e){throw deny();}
    }
    private static String hex(byte[] data){
        StringBuilder out=new StringBuilder(data.length*2);
        for(byte b:data){int n=b&255;out.append("0123456789abcdef".charAt(n>>4)).append("0123456789abcdef".charAt(n&15));}
        return out.toString();
    }
    private static String id(String s)throws GeneralSecurityException{
        if(s==null||!s.matches("[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}"))throw deny();return s;
    }
    public static boolean privateIPv4(String host){
        if(host==null)return false;String[] p=host.split("\\.",-1);
        if(p.length!=4)return false;
        int[] a=new int[4];
        for(int i=0;i<4;i++){if(!p[i].matches("0|[1-9][0-9]{0,2}"))return false;a[i]=Integer.parseInt(p[i]);if(a[i]>255)return false;}
        return a[0]==10||(a[0]==172&&a[1]>=16&&a[1]<=31)||(a[0]==192&&a[1]==168);
    }
    /** For display only. This must NOT be used as the independent expected fingerprint. */
    public static String previewFingerprint(byte[] raw)throws GeneralSecurityException{
        Map<String,String> e=parse(raw,ENVELOPE,true);
        return hex(MessageDigest.getInstance("SHA-256").digest(decode(e.get("cert"),4096)));
    }
    public static BenchProfile verify(byte[] raw,String audience,String expectedFingerprint,long now)throws GeneralSecurityException{
        Map<String,String> envelope=parse(raw,ENVELOPE,true);
        byte[] der=decode(envelope.get("cert"),4096),payload=decode(envelope.get("payload"),4096),signature=decode(envelope.get("signature"),256);
        if(signature.length!=256||expectedFingerprint==null||!expectedFingerprint.matches("[a-f0-9]{64}")||
            !hex(MessageDigest.getInstance("SHA-256").digest(der)).equals(expectedFingerprint))throw deny();
        X509Certificate cert=(X509Certificate)CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
        if(!java.util.Arrays.equals(der,cert.getEncoded())||!(cert.getPublicKey() instanceof RSAPublicKey)||
            ((RSAPublicKey)cert.getPublicKey()).getModulus().bitLength()!=2048||cert.getBasicConstraints()<0||
            !cert.getIssuerX500Principal().equals(cert.getSubjectX500Principal()))throw deny();
        cert.checkValidity(new Date(now*1000L));cert.verify(cert.getPublicKey());
        boolean withUpdate=new String(payload,StandardCharsets.US_ASCII).contains("\"schema_version\":2,");
        Signature check=Signature.getInstance("SHA256withRSA");check.initVerify(cert.getPublicKey());check.update(withUpdate?UPDATE_DOMAIN:DOMAIN);check.update(payload);
        if(!check.verify(signature))throw deny();
        Map<String,String> row=parse(payload,withUpdate?UPDATE_FIELDS:FIELDS,false);
        if(!(withUpdate?"2":"1").equals(row.get("schema_version"))||!"test".equals(row.get("profile"))||audience==null||!audience.equals(row.get("audience"))||
            !expectedFingerprint.equals(row.get("ca_sha256")))throw deny();
        String host=row.get("host");if(!privateIPv4(host))throw deny();
        Collection<List<?>> names=cert.getSubjectAlternativeNames();
        if(names==null||names.size()!=1)throw deny();
        List<?> san=names.iterator().next();
        if(san.size()!=2||!Integer.valueOf(7).equals(san.get(0))||!host.equals(san.get(1)))throw deny();
        long begin=Long.parseLong(row.get("issued_epoch")),end=Long.parseLong(row.get("expires_epoch")),fixture=Long.parseLong(row.get("fixture_epoch"));
        if(begin<=0||now<begin||now>=end||end>4102444800L||end-begin>1800||fixture<=0||fixture>4102444800L)throw deny();
        id(row.get("org"));id(row.get("event"));id(row.get("device"));
        Set<String> active=new HashSet<>();
        switch(audience){
            case "attendee-staff-android":java.util.Collections.addAll(active,"port_attendee","port_console","port_offline","port_staff_public","port_website_public");
                if(!row.get("badge_key").matches("[a-f0-9]{64}"))throw deny();break;
            case "staff-windows":java.util.Collections.addAll(active,"port_console","port_logistics","port_offline");break;
            case "owner-android":case "owner-windows":active.add("port_owner");break;
            default:throw deny();
        }
        if(!"attendee-staff-android".equals(audience)&&!"-".equals(row.get("badge_key")))throw deny();
        Set<Integer> unique=new HashSet<>();
        for(String p:PORTS){int port=Integer.parseInt(row.get(p));if(active.contains(p)){if(port<1||port>65535||!unique.add(port))throw deny();}else if(port!=0)throw deny();}
        if(withUpdate){
            int port=Integer.parseInt(row.get("port_update"));long seq=Long.parseLong(row.get("update_sequence"));
            if(port<1||port>65535||!unique.add(port)||seq<1||seq>2147483647L||!"development-test".equals(row.get("update_channel"))||
                !"linux-armv7-cpython313".equals(row.get("update_host_platform"))||!row.get("update_host_key_id").matches("[a-f0-9]{64}")||
                !row.get("update_manifest_sha256").matches("[a-f0-9]{64}")||!row.get("update_public_point").matches("04[a-f0-9]{128}"))throw deny();
            id(row.get("update_release_id"));
        }
        return new BenchProfile(row,der);
    }
    public String audience(){return row.get("audience");}
    public String org(){return row.get("org");}
    public String event(){return row.get("event");}
    public String device(){return row.get("device");}
    public String host(){return row.get("host");}
    public String fingerprint(){return row.get("ca_sha256");}
    public long expiresEpoch(){return Long.parseLong(row.get("expires_epoch"));}
    public long fixtureClock(long now)throws GeneralSecurityException {
        long start=Long.parseLong(row.get("issued_epoch"));if(now<start||now>=expiresEpoch())throw deny();
        return Long.parseLong(row.get("fixture_epoch"))+(now-start);
    }
    public boolean hasUpdate(){return "2".equals(row.get("schema_version"));}
    public String updateChannel(){return row.get("update_channel");}
    public String updateHostPlatform(){return row.get("update_host_platform");}
    public String updateHostKeyId(){return row.get("update_host_key_id");}
    public String updateManifestSha256(){return row.get("update_manifest_sha256");}
    public String updateReleaseId(){return row.get("update_release_id");}
    public long updateSequence()throws GeneralSecurityException{if(!hasUpdate())throw deny();return Long.parseLong(row.get("update_sequence"));}
    public byte[] updatePoint()throws GeneralSecurityException{
        if(!hasUpdate())throw deny();String s=row.get("update_public_point");byte[] out=new byte[65];
        for(int i=0;i<65;i++)out[i]=(byte)Integer.parseInt(s.substring(i*2,i*2+2),16);return out;
    }
    public String origin(String port)throws GeneralSecurityException{
        if((!java.util.Arrays.asList(PORTS).contains(port)&&!(hasUpdate()&&"port_update".equals(port)))||"0".equals(row.get(port)))throw deny();
        return "https://"+host()+":"+row.get(port);
    }
    /** JCA clients accept the explicit test certificate DER, never global OS trust. */
    public String certificateBase64(){return Base64.getEncoder().encodeToString(certificate);}
    public byte[] badgePublicKey()throws GeneralSecurityException{
        String s=row.get("badge_key");if(!s.matches("[a-f0-9]{64}"))throw deny();
        byte[] out=new byte[32];for(int i=0;i<32;i++)out[i]=(byte)Integer.parseInt(s.substring(i*2,i*2+2),16);return out;
    }
}
