namespace VPSPanel.Relay;

// Only accessed under the Relay admission lock. Ordering by last access also orders expiry.
internal sealed class AffinityCache(int capacity, TimeSpan ttl)
{
    private sealed record Binding(string Key, string Exit, DateTimeOffset Until);
    private readonly Dictionary<string,LinkedListNode<Binding>> items = new(StringComparer.Ordinal);
    private readonly LinkedList<Binding> order = new();
    private void RemoveFirst() { items.Remove(order.First!.Value.Key); order.RemoveFirst(); }
    private void Expire(DateTimeOffset now)
    {
        while (order.First is { } first && first.Value.Until <= now) RemoveFirst();
    }
    internal string? Find(string key, DateTimeOffset now)
    {
        Expire(now);
        return items.GetValueOrDefault(key)?.Value.Exit;
    }
    internal void Bind(string key, string exit, DateTimeOffset now)
    {
        Expire(now);
        if (items.Remove(key, out var prior)) order.Remove(prior);
        if (items.Count >= capacity) RemoveFirst();
        items.Add(key, order.AddLast(new Binding(key, exit, now + ttl)));
    }
    internal Dictionary<string,string> Snapshot(DateTimeOffset now)
    {
        Expire(now);
        return items.ToDictionary(p => p.Key, p => p.Value.Value.Exit);
    }
}
