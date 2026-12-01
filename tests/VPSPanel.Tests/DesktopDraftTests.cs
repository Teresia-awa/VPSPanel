using VPSPanel.Core;

namespace VPSPanel.Tests;

public sealed class DesktopDraftTests
{
    [Fact]
    public async Task SavedChangesSurviveNavigationAndRestartAndCanBeDiscardedTogether()
    {
        var directory = Directory.CreateTempSubdirectory("panel-draft-test-");
        try
        {
            var session = PanelSession.Demo(directory.FullName);
            Assert.Empty(session.LocalChanges());
            var host = session.Current!;
            var ids = host.Workspace.Items.Select(x => x.Id).ToArray();
            session.SetExitsEnabled(ids, false);
            session.SaveRules(host.Policy with { Scheduling = SchedulingMode.Balanced }, new(true, 2, 5));
            session.SaveDohResolvers(host.DeployedDohResolvers, DohResolvers.Overseas);
            var persisted = PanelSession.Demo(directory.FullName);
            var changes = persisted.LocalChanges();
            Assert.Contains(changes, text => text.Contains("均衡负载"));
            Assert.Contains(changes, text => text.Contains("停用"));
            Assert.Contains(changes, text => text.Contains("整体限速"));
            Assert.Contains(changes, text => text.Contains("DoH"));
            foreach (var exit in host.Workspace.Items)
                Assert.DoesNotContain(changes, text => text.Contains(exit.Secret, StringComparison.Ordinal));
            await Assert.ThrowsAsync<PanelException>(() => persisted.PreviewProduction(default));
            Assert.Equal(changes, persisted.LocalChanges());
            persisted.DiscardLocalDrafts();
            Assert.Empty(PanelSession.Demo(directory.FullName).LocalChanges());
            Assert.All(persisted.Current!.Workspace.Items, exit => Assert.True(exit.Enabled));
            Assert.Equal(DohResolvers.Domestic, persisted.Current.Bootstrap);
        }
        finally { directory.Delete(true); }
    }
}
