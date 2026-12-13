using Xunit;

// 测试类中存在端口绑定（DnsBroker 127.0.0.1:53、CaptiveResponder 动态端口、Preflight 探测），
// 禁用程序集级并行以避免端口竞争。
[assembly: CollectionBehavior(DisableTestParallelization = true)]