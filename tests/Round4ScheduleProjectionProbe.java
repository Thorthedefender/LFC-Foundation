package lfc.android;

import java.nio.file.Files;
import java.nio.file.Path;
import lfc.android.api.PublicScheduleCache;

/** Consume selected synthetic Staff public JSON, no live provider access. */
public final class Round4ScheduleProjectionProbe {
    public static void main(String[] args)throws Exception{
        Path raw=Path.of(args[0]);
        Path cache=Path.of(args[2]);
        PublicScheduleCache publicCache=new PublicScheduleCache(cache);
        ScheduleContent current=new ScheduleContent(publicCache.save(args[1],Files.readAllBytes(raw),1000));
        ScheduleContent cached=new ScheduleContent(publicCache.load(args[1],1001));
        if(!current.body.equals(cached.body)||!cached.status.contains("not current"))
            throw new AssertionError("Offline cache presentation diverged");
        System.out.println(current.status);
        System.out.println(current.body);
    }
}
