namespace VPSPanel.Core;

public sealed partial class PanelSession
{
    private static ManagedHost WithoutDrafts(ManagedHost host) => host with
    {
        Workspace = host.Workspace with { Drafts = [], Deleted = [] },
        Rules = null, Total = host.DeployedTotal, DnsResolversDraft = null,
        FollowHealthyDnsDraft = null, DnsOnFailureDraft = null
    };

    public IReadOnlyList<string> LocalChanges()
    {
        if (Current is not { Workspace.Snapshot: not null } host) return [];
        // The desktop cannot edit direct outbounds. Unmanaged snapshots may contain several.
        var snapshot=host.Workspace.Snapshot;
        var editable=host with { Workspace=host.Workspace with { Snapshot=snapshot with {
            Outbounds=snapshot.Outbounds.Where(e=>e.Kind!="中转直连").ToArray()
        } } };
        return PlanChanges.Compare(BuildRelayPlan(WithoutDrafts(editable)), BuildRelayPlan(editable));
    }

    public void SetExitsEnabled(string[] ids, bool enabled)
    {
        if (Current is not {} host || ids.Length == 0) throw new PanelException("请先选择出口。");
        var workspace = host.Workspace;
        foreach (var item in workspace.Items.Where(p => ids.Contains(p.Id) && p.Enabled != enabled).ToArray())
            workspace = workspace.Save(item with { Enabled = enabled }, false);
        if (workspace == host.Workspace) return;
        Write(book.Selected!, host with { Workspace = workspace });
        Changed?.Invoke();
    }

    public void DiscardLocalDrafts()
    {
        if (Current is not { Workspace.Snapshot: not null } host) return;
        Write(book.Selected!, WithoutDrafts(host));
        Changed?.Invoke();
    }
}
