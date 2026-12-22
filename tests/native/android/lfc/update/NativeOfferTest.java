package lfc.update;
import java.nio.file.Files;
import java.nio.file.Paths;
public final class NativeOfferTest {
    private NativeOfferTest(){}
    public static void main(String[] args){
        try{
            if(args.length!=10)throw new IllegalArgumentException();
            NativeOffer.Verified result=NativeOffer.verify(Files.readAllBytes(Paths.get(args[0])),Files.readAllBytes(Paths.get(args[1])),Files.readAllBytes(Paths.get(args[2])),
                args[3],args[4],args[5],args[6],args[7],Long.parseLong(args[8]),Long.parseLong(args[9]));
            if(result.installAllowed())throw new IllegalStateException();
            System.out.println(result.status+" "+result.version+" "+result.sha256+" "+result.sequence);
        }catch(Exception denied){System.exit(2);}
    }
}
