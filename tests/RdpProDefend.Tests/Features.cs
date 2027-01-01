using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using RdpProDefend.Common;
using RdpProDefend.Service;
using RdpProDefend.Tray;

internal static partial class Tests
{
    private static void Features()
    {
        Console.WriteLine("1.3.0 / dashboard and backups");
        var now = DateTime.UtcNow;
        var activity = new ActivityWindow();
        activity.Record(now.AddMinutes(-60), "ban");
        activity.Record(now.AddMinutes(-59), "fail");
        activity.Record(now, "wouldban");
        var d = activity.Snapshot(now);
        Check(d.Bans.Sum()==0 && d.Failures[0]==1 && d.Simulated[59]==1, "60 buckets, independent of viewer");
        Check(activity.Snapshot(now.AddMinutes(60)).Simulated.Sum()==0, "expired buckets");
        var engine = NewEngine();
        engine.TestFeed(F("203.0.113.201","administrator"));
        for(int i=0;i<5100;i++) engine.TestFeed(F("-", "sample"));
        var live=Json.Deserialize<Dashboard>(engine.Handle(new PipeRequest{ Cmd="dashboard" }).Payload);
        Check(live.Bans.Sum()==1 && live.Status.HourTruncated,"dashboard survives viewer rollover");
        Check(TelegramAlerts.Format(4,2)=="RDP Pro Defender | New blocks: 4 | Critical alerts: 2","Telegram sends counts only");
        string dir=Directory.CreateDirectory(Path.Combine(Path.GetTempPath(),Guid.NewGuid().ToString("N"))).FullName;
        try
        {
            string bad=Path.Combine(dir,"lists.json");
            Check(Store.Load<ListsData>(bad).White.Count==0,"missing file accepts clean defaults");
            File.WriteAllText(bad,"{");
            bool stopped=false;
            try { Store.Load<ListsData>(bad); } catch(InvalidDataException) { stopped=true; }
            Check(stopped && File.ReadAllText(bad)=="{","corrupt configuration preserved instead of resetting");
            var lists=new ListsData();
            lists.White.Add(new ListEntry { Value="192.0.2.1" });
            File.WriteAllText(Path.Combine(dir,"telegram.dat"),"exclude");
            ConfigBackup.Create(dir,new Settings(),lists,new StateData(),false);
            string last=null;
            for(int i=0;i<6;i++)
            {
                System.Threading.Thread.Sleep(15);
                last=ConfigBackup.Create(dir,new Settings(),lists,new StateData(),true);
            }
            var root=Path.Combine(dir,"backups");
            Check(Directory.GetFiles(root,"manual-*.zip").Length==5 && Directory.GetFiles(root,"auto-*.zip").Length==1,"separate ring limits");
            using(var f=File.OpenRead(Path.Combine(root,last)))
            using(var zip=new ZipArchive(f,ZipArchiveMode.Read))
            {
                Check(zip.Entries.Count==3 && zip.GetEntry("telegram.dat")==null,"only configuration files");
                using(var r=new StreamReader(zip.GetEntry("lists.json").Open()))
                    Check(Json.Deserialize<ListsData>(r.ReadToEnd()).White.Single().Value=="192.0.2.1","allowlist round trip");
            }
        }
        finally { Directory.Delete(dir,true); }

        Console.WriteLine("1.3.0 / release verification");
        var current=new Version("1.3.0");
        var asset=new Updates.Asset { name="RdpProDefend-1.3.1.msi",size=3,
            browser_download_url=Updates.Repo+"/releases/download/v1.3.1/RdpProDefend-1.3.1.msi",
            digest="sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" };
        var rel=new Updates.Release {tag_name="v1.3.1",assets=new[]{asset}};
        var item=Updates.Select(rel,current);
        Check(item.Version=="1.3.1" && Updates.Select(rel,new Version("1.3.1"))==null && Updates.Select(rel,new Version("1.4.0"))==null,"newer versions only");
        rel.prerelease=true;
        Check(Updates.Select(rel,current)==null,"no previews");
        rel.prerelease=false;
        rel.draft=true;
        Check(Updates.Select(rel,current)==null,"no drafts");
        rel.draft=false;
        Updates.Verify(new MemoryStream(new byte[]{97,98,99}),item);
        bool refused=false;
        try { Updates.Verify(new MemoryStream(new byte[]{97,98,100}),item); } catch(InvalidDataException){refused=true;}
        Check(refused,"reject modified MSI");
        asset.browser_download_url="https://example.org/package.msi";
        refused=false;
        try { Updates.Select(rel,current); } catch(InvalidDataException){refused=true;}
        Check(refused,"reject alternate repository");
        asset.browser_download_url=item.Url;
        asset.digest=null;
        refused=false;
        try { Updates.Select(rel,current); } catch(InvalidDataException){refused=true;}
        Check(refused,"require asset digest");

        if(Environment.OSVersion.Platform==PlatformID.Win32NT)
        {
            var model=new Settings();
            var english=new EnglishSettings(model);
            var field=english.GetProperties()["StrictMaxAttempts"];
            field.SetValue(english.GetPropertyOwner(field),7);
            Check(model.StrictMaxAttempts==7 && english.GetProperties()["AdminSids"]==null,"English editable settings preserve access restrictions");
            foreach(bool dark in new[]{false,true})
            {
                Appearance.Dark=dark;
                Appearance.English=dark;
                using(var form=new MainForm())
                {
                    form.CreateControl();
                    form.Present(live);
                    form.ShowAbout();
                    Check(form.Controls.Count>=2,"WinForms dashboard and About "+(dark?"EN dark":"RU light"));
                }
            }
        }
    }

    private static int VerifyMsi(string path)
    {
        Updates.VerifyProduct(path,AppInfo.Version);
        try { Updates.VerifyProduct(path,"0.0.1"); return 1; }
        catch(InvalidDataException) { Console.WriteLine("Verified MSI identity, version and rejection of mismatched version."); return 0; }
    }
}
