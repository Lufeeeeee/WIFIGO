using System.Text;
using System.Text.RegularExpressions;

namespace WiFiGo.Core.Diagnostics;

/// 单条日志（PRD 20.2.2）。
public sealed record LogEntry(DateTimeOffset Ts, string Level, string Module, string Event, string Detail);

/// 环形日志（PRD 20.2.2）。
/// 约束实现：
/// 1. Write 为 O(1)：临界区内只做一次数组赋值 + 计数更新，工号取模覆盖旧项，不做队列、不阻塞调用线程；
/// 2. Detail 写入前脱敏：URL 只保留 host，password/cookie/token 等值打码；
/// 3. 本类自身从不创建日志文件；仅 Dump（用户手动导出）与 WriteCrashDump（崩溃一次性导出）落盘；
/// 4. 崩溃时把 ring buffer 写到 %TEMP%\WiFiGO-crash-&lt;pid&gt;.log（仅此一次，进程内幂等）。
public sealed class RingLog
{
    private const int InfoLevel = 0;
    private const int WarningLevel = 1;
    private const int ErrorLevel = 2;

    private readonly LogEntry[] _buffer;
    private int _head;          // 下一个写入槽位
    private int _count;         // 当前有效条数（≤ capacity）
    private readonly object _gate = new();
    private readonly int _minLevel;
    private int _crashDumpWritten;   // 0/1，Interlocked 保证"仅此一次"

    private static readonly Regex SecretValue = new(
        @"(?i)\b(password|passwd|pwd|cookie|cookies|token|secret|api[_-]?key)\s*[=:]\s*[^\s;,&]+",
        RegexOptions.Compiled);

    private static readonly Regex UrlPattern = new(
        @"https?://[^\s<>""']+",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    public RingLog(int capacity = 5000, string minLevel = "Info")
    {
        if (capacity < 1) capacity = 5000;
        _buffer = new LogEntry[capacity];
        _minLevel = ParseLevel(minLevel);
    }

    public int Capacity { get { lock (_gate) return _buffer.Length; } }

    public int Count { get { lock (_gate) return _count; } }

    /// 写入不得阻塞调用线程：临界区内只做数组赋值 + 计数更新（O(1)，取模覆盖旧项）。
    public void Write(string level, string module, string evt, string detail = "")
    {
        var lvl = ParseLevel(level);
        if (lvl < _minLevel) return;

        var entry = new LogEntry(DateTimeOffset.Now, NormalizeLevel(level), module, evt, SanitizeDetail(detail));
        lock (_gate)
        {
            _buffer[_head] = entry;
            _head = (_head + 1) % _buffer.Length;
            if (_count < _buffer.Length) _count++;
        }
    }

    public void Info(string module, string evt, string detail = "") => Write("Info", module, evt, detail);
    public void Warning(string module, string evt, string detail = "") => Write("Warning", module, evt, detail);
    public void Error(string module, string evt, string detail = "") => Write("Error", module, evt, detail);

    /// 快照，最新在前，最多 max 条。
    public IReadOnlyList<LogEntry> Snapshot(int max = 500)
    {
        if (max < 0) max = 0;
        lock (_gate)
        {
            var n = Math.Min(Math.Min(_count, max), _buffer.Length);
            var result = new List<LogEntry>(n);
            var cap = _buffer.Length;
            for (var i = 0; i < n; i++)
            {
                var idx = (_head - 1 - i + cap * 2) % cap;   // 从最新往旧走
                var entry = _buffer[idx];
                if (entry is not null) result.Add(entry);
            }
            return result;
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            Array.Clear(_buffer, 0, _buffer.Length);
            _head = 0;
            _count = 0;
        }
    }

    /// 用户手动"导出日志"时调用：全量按时间序（旧→新）写文本文件。
    public void Dump(string path)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        var sb = new StringBuilder();
        foreach (var e in Snapshot(int.MaxValue).Reverse())
        {
            sb.Append(e.Ts.ToString("yyyy-MM-dd HH:mm:ss.fffzzz"))
              .Append(" [").Append(e.Level).Append("] ")
              .Append(e.Module).Append(" | ")
              .Append(e.Event).Append(" | ")
              .AppendLine(e.Detail);
        }
        File.WriteAllText(path, sb.ToString(), Encoding.UTF8);
    }

    /// 崩溃时把 ring buffer 写到 %TEMP%\WiFiGO-crash-&lt;pid&gt;.log。仅此一次：进程内重复调用幂等。
    public void WriteCrashDump(int pid)
    {
        if (Interlocked.Exchange(ref _crashDumpWritten, 1) != 0) return;
        try
        {
            var path = Path.Combine(Path.GetTempPath(), $"WiFiGO-crash-{pid}.log");
            Dump(path);
        }
        catch
        {
            // 崩溃路径上绝不再抛
        }
    }

    /// 脱敏（PRD 20.2.2 约束 2）：
    /// - URL 只保留 scheme://host（丢路径/查询/片段）；
    /// - password/cookie/token/secret/key 的赋值一律打码。
    public static string SanitizeDetail(string? detail)
    {
        if (string.IsNullOrEmpty(detail)) return "";
        var text = detail!;

        text = UrlPattern.Replace(text, m =>
        {
            var url = m.Value;
            var schemeEnd = url.IndexOf("://", StringComparison.Ordinal);
            if (schemeEnd < 0) return url;
            var restStart = schemeEnd + 3;
            var restEnd = restStart;
            while (restEnd < url.Length && url[restEnd] != '/' && url[restEnd] != '?' && url[restEnd] != '#')
                restEnd++;
            return url[..restEnd];   // scheme://host[:port]，丢弃 path/query/fragment
        });

        text = SecretValue.Replace(text, m => m.Groups[1].Value + "=***");
        return text;
    }

    private static int ParseLevel(string level) => level switch
    {
        "Error" or "ERROR" or "Err" or "E" => ErrorLevel,
        "Warning" or "WARN" or "Warn" or "W" => WarningLevel,
        _ => InfoLevel
    };

    private static string NormalizeLevel(string level) => ParseLevel(level) switch
    {
        ErrorLevel => "Error",
        WarningLevel => "Warning",
        _ => "Info"
    };
}
