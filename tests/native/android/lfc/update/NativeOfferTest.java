package lfc.update;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Base64;
public final class NativeOfferTest {
    private NativeOfferTest(){}
    public static void main(String[] args){
        try{
            if(args.length==12&&"https".equals(args[0])){
                NativeOfferSource source=new NativeOfferSource(args[1],args[5],args[4],Base64.getEncoder().encodeToString(Files.readAllBytes(Paths.get(args[2]))));
                NativeOffer.Verified result=source.check(Files.readAllBytes(Paths.get(args[3])),args[11],args[6],args[7],args[8],Long.parseLong(args[9]),Long.parseLong(args[10]));
                if(result.installAllowed())throw new IllegalStateException();
                System.out.println(result.status+" "+result.version+" "+result.sha256+" "+result.sequence);return;
            }
            if(args.length!=10&&args.length!=11)throw new IllegalArgumentException();
            byte[] raw=Files.readAllBytes(Paths.get(args[0])),sig=Files.readAllBytes(Paths.get(args[1])),key=Files.readAllBytes(Paths.get(args[2]));
            NativeOffer.Verified result=args.length==11?NativeOffer.verifyP256(raw,sig,key,args[10],args[3],args[4],args[5],args[6],args[7],Long.parseLong(args[8]),Long.parseLong(args[9])):
                NativeOffer.verify(raw,sig,key,args[3],args[4],args[5],args[6],args[7],Long.parseLong(args[8]),Long.parseLong(args[9]));
            if(result.installAllowed())throw new IllegalStateException();
            System.out.println(result.status+" "+result.version+" "+result.sha256+" "+result.sequence);
        }catch(Exception denied){System.exit(2);}
    }
}
