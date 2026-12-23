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
import lfc.android.api.StaffOperations;
import lfc.android.api.Workboard;
import lfc.android.api.StaffShifts;
import lfc.android.api.StaffDesk;
import lfc.android.api.StaffDeskStore;
import lfc.android.api.BadgeDisplay;
import java.nio.file.Path;
import javax.crypto.KeyGenerator;
import lfc.android.PublicFeed;

/** Real native portable client flows over fixed TLS loopback bridge to shared providers. */
public final class UnifiedBenchTest {
    private static String id(){return UUID.randomUUID().toString();}
    private static void require(boolean good){if(!good)throw new IllegalStateException("Unified bench invariant");}
    private static String read(String path)throws Exception{return new String(Files.readAllBytes(Paths.get(path)),StandardCharsets.US_ASCII).trim();}
    private static Workboard.Task taskByTitle(Workboard.View view,String title){
        for(Workboard.Task task:view.tasks)if(title.equals(task.title))return task;
        throw new IllegalStateException("Expected synthetic task missing");
    }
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
            AttendeeFlow.Account profile=flow.register("Synthetic unified attendee");require(profile.registered);
            List<AttendeeFlow.Tier> tiers=flow.catalog();require(tiers.size()==1);
            AttendeeFlow.Review review=flow.prepare(tiers.get(0).id,1,null);
            try{flow.finishOrder();throw new IllegalStateException("Pending order was discarded");}catch(AttendeeFlow.UnresolvedOrderException expected){}
            require("captured".equals(flow.confirmPayment(review.order,true)));
            Map<?,?> line=(Map<?,?>)((List<?>)ac.orderLines(review.order).get("lines")).get(0);
            String credential=flow.badge(review.order,(String)line.get("hold_id"),1);
            sc.connect(staff,reg);require(Boolean.TRUE.equals(sc.session().get("staff_mfa")));
            StaffShifts.View shiftView=sc.shiftView();require(shiftView.shifts.size()==1&&!shiftView.limited);
            StaffShifts.Shift shift=shiftView.shifts.get(0);require("Test registration desk".equals(shift.name)&&shift.capacity==4);
            try{sc.requestShift(shift,false);throw new IllegalStateException("Unreviewed shift request accepted");}catch(java.io.IOException expected){}
            StaffShifts.Request requested=sc.requestShift(shift,true);require("pending".equals(requested.state));
            require(requested.id.equals(sc.requestShift(shift,true).id));
            Workboard.View board=sc.workboard();require(board.tasks.size()==2&&board.announcements.size()==1&&board.inventory.size()==1&&!board.limited);
            Workboard.Task task=taskByTitle(board,"Test desk preparation");require("assigned".equals(task.state));
            require("in-progress".equals(sc.advanceTask(task,"in-progress",false)));
            try{sc.advanceTask(task,"in-progress",false);throw new IllegalStateException("Stale task revision accepted");}catch(java.io.IOException expected){}
            Workboard.Task current=taskByTitle(sc.workboard(),"Test desk preparation");require(current.revision==task.revision+1&&"in-progress".equals(current.state));
            require("completed".equals(sc.advanceTask(current,"completed",false)));
            require("completed".equals(taskByTitle(sc.workboard(),"Test desk preparation").state));

            StaffOperations.Program program=sc.program();require(program.items.size()==1&&program.rooms.size()==1&&program.panels.size()==1);
            require("published".equals(program.items.get(0).state)&&"Test Main Hall".equals(program.rooms.get(0).name));
            StaffOperations.Vendors vendors=sc.vendors();require(vendors.applications.size()==1&&"Synthetic artist".equals(vendors.applications.get(0).name)&&"published".equals(vendors.applications.get(0).allocation));
            Map<String,Object> result=sc.checkIn(id(),id(),credential);
            require("confirmed".equals(((Map<?,?>)result.get("result")).get("status")));
            result=sc.checkIn(id(),id(),credential);
            require("already-confirmed".equals(((Map<?,?>)result.get("result")).get("status")));
            // Actual integrated registration-desk feature against the same event,
            // using a disposable encrypted Java journal just for local validation.
            final long base=Long.parseLong(a[14]),wall=Long.parseLong(a[15]);
            java.util.function.LongSupplier clock=()->base+System.currentTimeMillis()/1000L-wall;
            BadgeDisplay verifier=new BadgeDisplay(org,event,Base64.getDecoder().decode(a[13]),clock);
            BadgeDisplay.Verified original=verifier.verify(credential);
            Path folder=Files.createTempDirectory("lfc-unified-desk-");
            try{
                KeyGenerator generator=KeyGenerator.getInstance("AES");generator.init(256);
                StaffDeskStore journal=new StaffDeskStore(folder.resolve("replacement.lfc"),generator.generateKey(),sc.actor(),org,event,a[12]);
                try(StaffDesk desk=new StaffDesk(sc,sc.session(),verifier,()->true,clock,journal)){
                    StaffDesk.Lookup lookup=desk.lookup(profile.attendeeId);require(lookup.attendee.equals(profile.attendeeId)&&lookup.badges.size()==1);
                    StaffDesk.Badge selected=lookup.badges.get(0);require(selected.id.equals(original.badgeId)&&selected.checkedIn);
                    desk.prepare(selected);BadgeDisplay.Verified replacement=desk.submit();
                    require(replacement.badgeId.equals(original.badgeId)&&replacement.revision==original.revision+1);
                    Map<String,Object> old=sc.checkIn(id(),id(),credential);require("revoked-or-unknown".equals(((Map<?,?>)old.get("result")).get("status")));
                    require(!Files.exists(folder.resolve("replacement.lfc")));
                }
            }finally{Files.deleteIfExists(folder.resolve("replacement.lfc"));Files.deleteIfExists(folder);}
            require("enrolled".equals(sc.enroll(a[12]).get("state")));
            require(sc.lease(a[12],300).containsKey("lease"));
            require("confirmed".equals(flow.finishOrder()));
            AttendeeFlow.Review second=flow.prepare(tiers.get(0).id,1,null);
            require(!review.order.equals(second.order)&&second.total==review.total&&second.paymentRequired());
            require("captured".equals(flow.confirmPayment(second.order,true)));
            require("confirmed".equals(flow.finishOrder())&&flow.orderHistory().orders.size()==2&&!flow.orderHistory().truncated);
            flow.close();
        }
        System.out.println("Shared provider actual native Android account, two final-receipt-gated distinct checkouts, badge, staff admission/duplicate, scoped lookup and signed replacement, device lease, staff program/vendor projections, reviewed shift request and scoped workboard task progress and public vendor/Website workflows passed.");
    }
}
