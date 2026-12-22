package lfc.bench;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.nio.charset.StandardCharsets;
import lfc.android.api.AttendeeClient;
import lfc.android.api.AttendeeFlow;
import lfc.android.api.StaffClient;
import lfc.android.PublicFeed;

/** Real native portable client flows over fixed TLS loopback bridge to shared providers. */
public final class UnifiedBenchTest {
    private static String id(){return UUID.randomUUID().toString();}
    private static void require(boolean good){if(!good)throw new IllegalStateException("Unified bench invariant");}
    private static String read(String path)throws Exception{return new String(Files.readAllBytes(Paths.get(path)),StandardCharsets.US_ASCII).trim();}
    public static void main(String[] a)throws Exception{
        String ca=Base64.getEncoder().encodeToString(Files.readAllBytes(Paths.get(a[7]))),org=a[5],event=a[6];
        String attendee=read(a[8]),staff=read(a[9]),reg=read(a[10]),legacy=read(a[11]);
        PublicFeed feed=new PublicFeed(a[3],a[4],org,event,ca);
        require(feed.vendors().contains("Synthetic artist"));
        require(feed.content().body.contains("Test venue information")||feed.published().eventId.equals(event));
        try(AttendeeClient ac=new AttendeeClient(a[0],org,event,ca);StaffClient sc=new StaffClient(a[1],a[2],org,event,ca)){
            try{ac.connect(staff);throw new IllegalStateException("Staff accepted as attendee");}catch(java.io.IOException good){}
            try{sc.connect(legacy,reg);throw new IllegalStateException("Legacy accepted as Android staff");}catch(java.io.IOException good){}
            AttendeeFlow flow=new AttendeeFlow(ac,()->true);
            require(!flow.connect(attendee).registered);
            require(flow.register("Synthetic unified attendee").registered);
            List<AttendeeFlow.Tier> tiers=flow.catalog();require(tiers.size()==1);
            AttendeeFlow.Review review=flow.prepare(tiers.get(0).id,1,null);
            require("captured".equals(flow.confirmPayment(review.order,true)));
            Map<?,?> line=(Map<?,?>)((List<?>)ac.orderLines(review.order).get("lines")).get(0);
            String credential=flow.badge(review.order,(String)line.get("hold_id"),1);
            sc.connect(staff,reg);require(Boolean.TRUE.equals(sc.session().get("staff_mfa")));
            require(!((List<?>)sc.shifts().get("items")).isEmpty());
            Map<String,Object> result=sc.checkIn(id(),id(),credential);
            require("confirmed".equals(((Map<?,?>)result.get("result")).get("status")));
            result=sc.checkIn(id(),id(),credential);
            require("already-confirmed".equals(((Map<?,?>)result.get("result")).get("status")));
            require("enrolled".equals(sc.enroll(a[12]).get("state")));
            require(sc.lease(a[12],300).containsKey("lease"));
            flow.close();
        }
        System.out.println("Shared provider actual native Android account, checkout, badge, staff admission/duplicate, device lease and public vendor/Website workflows passed.");
    }
}
