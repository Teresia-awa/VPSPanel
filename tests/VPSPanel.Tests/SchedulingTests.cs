using Xunit.Abstractions;
using VPSPanel.Core;
using VPSPanel.Relay;

namespace VPSPanel.Tests;

public class SchedulingTests(ITestOutputHelper output)
{
    [Theory]
    [InlineData(SchedulingMode.LatencyFirst, .87, .91)]
    [InlineData(SchedulingMode.Balanced, .63, .68)]
    public void DistributionAcrossIndependentSites(SchedulingMode mode, double min, double max)
    {
        var engine = new RuleEngine(RoutingPolicy.Empty with { Scheduling = mode }, new("."));
        LinkSample Link(string id,int ms) => new(id,false,true,ms,ms,0,0,0,1,0);
        var sample = new RelaySnapshot(DateTimeOffset.UnixEpoch,0,[Link("fast",40), Link("slow",230)]);
        int fast = Enumerable.Range(0,10000).Count(i => engine.Select($"site-{i}.com",sample).Exit == "fast");
        output.WriteLine($"{mode} fast={fast} slow={10000-fast}");
        Assert.InRange(fast / 10000d,min,max);
    }

    [Fact]
    public void SameSiteAcrossTcpUdpAndConsecutiveProbeWindows()
    {
        var runtime = new RoutingRuntime();
        var plan = new RelayPlan(RoutingPolicy.Empty, new[] { "A", "B" }.Select(id => new RelayExit(id,id,false,true,new(),new())).ToArray(), new());
        runtime.Publish(new(plan,[new("A","a",1),new("B","b",2)]),new(plan.Policy,new(".")),new HashSet<string>{"a","b"});
        void Round(double a,double b) {runtime.Observe("a",true,a);runtime.Observe("b",true,b);runtime.FinishProbeRound();}
        for(int i=0;i<7;i++) Round(40,40);
        using var existing = runtime.Open("www.example.co.uk",false,default);
        var tag = existing.Line.Lane.Tag;
        string Open(bool udp){using var lease=runtime.Open("api.example.co.uk",udp,default);return lease.Line.Lane.Tag;}
        for (int i=0;i<100;i++) {Round(40+i%3,41-i%3);Assert.Equal(tag,Open(i%2==0));}
        for(int i=0;i<3;i++){
            Round(tag=="a"?600:40,tag=="b"?600:40);
            if(i<2)Assert.Equal(tag,Open(false));
        }
        var other=Open(true);Assert.NotEqual(tag,other);Assert.False(existing.Stop.IsCancellationRequested);
        runtime.Observe(other,false,null);runtime.Observe(other,false,null);Assert.Equal(tag,Open(false));
        runtime.Observe(tag,false,null);runtime.Observe(tag,false,null);Assert.Throws<PanelException>(()=>Open(true));
    }
    [Fact]
    public void SlidingExpiryAndLeastRecentlyUsedEviction()
    {
        var cache=new AffinityCache(2,TimeSpan.FromMinutes(10));var t=DateTimeOffset.UnixEpoch;
        cache.Bind("one","A",t);cache.Bind("two","B",t);cache.Bind("one","A",t.AddMinutes(5));
        cache.Bind("three","C",t.AddMinutes(7));Assert.Null(cache.Find("two",t.AddMinutes(8)));
        Assert.Equal("A",cache.Find("one",t.AddMinutes(11)));Assert.Null(cache.Find("one",t.AddMinutes(15)));
        Assert.Single(cache.Snapshot(t.AddMinutes(15)));
        Assert.Equal("store.github.io", StickyTargets.Site("www.store.github.io"));
        Assert.Equal("city.kawasaki.jp", StickyTargets.Site("x.city.kawasaki.jp"));
        Assert.Equal("2001:db8::1", StickyTargets.Site("2001:0db8::1"));
    }
}
