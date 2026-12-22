package lfc.update;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Base64;
public final class NativeStageTest {
    private NativeStageTest(){}
    public static void main(String[] args){
        try{
            if(args.length!=12)throw new IllegalArgumentException();
            NativeOfferSource source=new NativeOfferSource(args[0],args[5],args[4],Base64.getEncoder().encodeToString(Files.readAllBytes(Paths.get(args[1]))));
            NativeOfferSource.StageResult result=source.stageTest(Paths.get(args[11]).toAbsolutePath(),
                Files.readAllBytes(Paths.get(args[2])),args[3],args[6],args[7],args[8],Long.parseLong(args[9]),Long.parseLong(args[10]));
            if(result.installAllowed())throw new IllegalStateException();
            System.out.println(result.status+" "+result.name+" "+result.version+" "+result.sequence);
        }catch(Exception denied){System.exit(2);}
    }
}
