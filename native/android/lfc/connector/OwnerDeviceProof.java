package lfc.connector;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.AlgorithmParameters;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.util.Set;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Collections;
import java.util.regex.Pattern;

/** Shared portable challenge verification. Android OS key custody is a separate adapter. */
public final class OwnerDeviceProof {
    private OwnerDeviceProof() {}
    private static final String ID="[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}";
    private static final Pattern ROUTE=Pattern.compile("/owner/v1/(windows|android)/orgs/("+ID+")/events/("+ID+")/devices/("+ID+")/([a-z-]+)");
    private static final Set<String> COMMANDS=Collections.unmodifiableSet(new HashSet<>(Arrays.asList("enroll","session-open","session-status","step-up","session-close","revoke",
            "targets-list","target-status","server-preview","server-approve","server-execute","server-diagnostics","server-config-preview",
            "app-status","app-preview","app-approve","app-execute","db-status","db-preview","db-approve","db-execute","summary-status","update-status",
    "device-admin-list","device-admin-preview","device-admin-approve","device-admin-execute","promotion-list","promotion-preview","promotion-approve","promotion-execute","bench-check-review","bench-check-queue")));
    private static GeneralSecurityException deny(){return new GeneralSecurityException("Exact owner request challenge denied");}
    private static boolean hex64(String s){return s!=null&&s.matches("[a-f0-9]{64}");}
    private static String digest(byte[] bytes)throws GeneralSecurityException{
        byte[] d=MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder out=new StringBuilder(64);
        for(byte b:d){int v=b&255;out.append("0123456789abcdef".charAt(v>>4)).append("0123456789abcdef".charAt(v&15));}
        return out.toString();
    }
    public static String requestDigest(String path,byte[] body,String audience,String device)throws GeneralSecurityException{
        if(path==null||path.length()>512||body==null||body.length<1||body.length>8192)throw deny();
        java.util.regex.Matcher route=ROUTE.matcher(path);
        if(!route.matches()||!COMMANDS.contains(route.group(5))||!route.group(4).equals(device)
                ||! ("lfc-owner-"+route.group(1)+"-api").equals(audience))throw deny();
        return digest(("LFC-OWNER-REQUEST-V1\nPOST\n"+path+"\n"+digest(body)).getBytes(StandardCharsets.US_ASCII));
    }
    private static boolean p256(PublicKey key)throws GeneralSecurityException{
        if(!(key instanceof ECPublicKey))return false;
        AlgorithmParameters parameters=AlgorithmParameters.getInstance("EC");
        parameters.init(new ECGenParameterSpec("secp256r1"));
        ECParameterSpec expected=parameters.getParameterSpec(ECParameterSpec.class),actual=((ECPublicKey)key).getParams();
        return actual!=null&&actual.getCurve().equals(expected.getCurve())&&actual.getGenerator().equals(expected.getGenerator())
            &&actual.getOrder().equals(expected.getOrder())&&actual.getCofactor()==expected.getCofactor();
    }
    /** Reconstruct the expected canonical transcript; never sign an opaque server message. */
    public static byte[] verifiedTranscript(String challengeId,byte[] serverMessage,String audience,String device,
            String approvedIpv6,String approvedFingerprint,String ownerProof,String path,byte[] body,PublicKey publicKey)
            throws GeneralSecurityException {
        if(!hex64(challengeId)||!hex64(approvedFingerprint)||device==null||!device.matches(ID)||
           approvedIpv6==null||!approvedIpv6.matches("[a-f0-9:]{2,39}")||!approvedIpv6.contains(":")||
           ownerProof==null||!ownerProof.matches("[A-Za-z0-9_-]{43}")||
           !p256(publicKey)||publicKey.getEncoded()==null||
           !digest(publicKey.getEncoded()).equals(approvedFingerprint)||serverMessage==null||serverMessage.length>2048)throw deny();
        String request=requestDigest(path,body,audience,device);
        String token=digest(ownerProof.getBytes(StandardCharsets.US_ASCII));
        String expected="LFC-OWNER-DEVICE-V1\n{\"audience\":\""+audience+"\",\"challenge\":\""+challengeId+
            "\",\"device\":\""+device+"\",\"peer_ipv6\":\""+approvedIpv6+"\",\"proof_sha256\":\""+token+
            "\",\"request_sha256\":\""+request+"\",\"spki_sha256\":\""+approvedFingerprint+"\"}";
        byte[] exact=expected.getBytes(StandardCharsets.US_ASCII);
        if(!MessageDigest.isEqual(exact,serverMessage))throw deny();
        return exact;
    }
    public static byte[] signVerified(String challengeId,byte[] serverMessage,String audience,String device,
            String approvedIpv6,String approvedFingerprint,String ownerProof,String path,byte[] body,
            PublicKey publicKey,PrivateKey privateKey)throws GeneralSecurityException{
        byte[] exact=verifiedTranscript(challengeId,serverMessage,audience,device,approvedIpv6,
                approvedFingerprint,ownerProof,path,body,publicKey);
        Signature sign=Signature.getInstance("SHA256withECDSA");
        sign.initSign(privateKey);sign.update(exact);
        return sign.sign();
    }
}
