package lfc.bench;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.io.IOException;
import lfc.update.NativeOfferSource;

/** Tests actual exported v2 profile with the exact packaged portable native client. */
public final class OfferProfileProbe {
    public static void main(String[] args)throws Exception{
        if(args.length!=8)throw new IllegalArgumentException("Exact profile inputs required");
        BenchProfile profile=BenchProfile.verify(Files.readAllBytes(Paths.get(args[0])),args[1],args[2],Long.parseLong(args[3]));
        if(!profile.hasUpdate()||!args[4].equals(profile.updateManifestSha256())||!args[5].equals(profile.updateReleaseId())||
            Long.parseLong(args[6])!=profile.updateSequence()||!profile.origin("port_update").equals("https://"+profile.host()+":"+args[7]))
            throw new IllegalStateException("Exact signed update offer profile mismatch");
        NativeOfferSource source=new NativeOfferSource(profile,()->false);
        try{source.checkBound();throw new IllegalStateException("Expired profile reached offer source");}
        catch(IOException denied){if(!denied.getMessage().contains("profile expired"))throw denied;}
        System.out.println(args[1]+" actual exact v2 client profile and pretransport expiry passed");
    }
}
