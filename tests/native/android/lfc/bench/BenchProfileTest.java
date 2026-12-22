package lfc.bench;
import java.nio.file.Files;
import java.nio.file.Paths;
public final class BenchProfileTest {
    public static void main(String[] args)throws Exception{
        try{
            byte[] raw=Files.readAllBytes(Paths.get(args[0]));
            BenchProfile result=BenchProfile.verify(raw,args[1],args[2],Long.parseLong(args[3]));
            if(!BenchProfile.previewFingerprint(raw).equals(result.fingerprint()))throw new IllegalStateException();
            if(result.hasUpdate()&&(!result.origin("port_update").startsWith("https://"+result.host()+":")||result.updatePoint().length!=65||result.updateSequence()<1))throw new IllegalStateException();
            System.out.println(result.audience()+" "+result.host()+" "+result.org()+" "+result.event()+" "+result.device());
        }catch(Exception denied){System.exit(2);}
    }
}
