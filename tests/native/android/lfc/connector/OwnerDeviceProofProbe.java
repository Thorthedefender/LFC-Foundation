package lfc.connector;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

/** Test fixture only: reads disposable private keys, not Android device keys. */
public final class OwnerDeviceProofProbe {
    public static void main(String[] args)throws Exception{
        Path root=Path.of(args[0]);
        String[] meta=Files.readString(root.resolve("meta.txt")).split("\n");
        byte[] body=Files.readAllBytes(root.resolve("body.json")),message=Files.readAllBytes(root.resolve("challenge.bin"));
        String token=Files.readString(root.resolve("test-token.txt"));
        KeyFactory f=KeyFactory.getInstance("EC");
        PublicKey pub=f.generatePublic(new X509EncodedKeySpec(Files.readAllBytes(root.resolve("public.der"))));
        PrivateKey priv=f.generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(root.resolve("disposable-private.der"))));
        // Verify exact intended request and peer before asking the key to sign anything.
        for(int i=0;i<3;i++){
            boolean denied=false;
            try{
                byte[] tampered=message.clone();
                if(i==0)tampered[0]^=1;
                OwnerDeviceProof.signVerified(meta[0],tampered,meta[1],meta[2],
                    i==1?"fd12::99":meta[3],meta[4],token,meta[5],
                    i==2?"{}".getBytes(java.nio.charset.StandardCharsets.US_ASCII):body,pub,priv);
            }catch(GeneralSecurityException ex){denied=true;}
            if(!denied)throw new IllegalStateException("Changed challenge/peer/body accepted");
        }
        Files.write(root.resolve("signature.bin"),OwnerDeviceProof.signVerified(meta[0],message,meta[1],meta[2],
                    meta[3],meta[4],token,meta[5],body,pub,priv));
    }
}
