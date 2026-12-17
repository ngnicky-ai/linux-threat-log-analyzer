using System.IO;
using System.Text;
using System.Text.Json;
using LinuxThreatAnalyzer.Models;

namespace LinuxThreatAnalyzer.Services;

public static class SnapshotStorageService
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    public static void SaveSnapshot(SystemInspectionSnapshot snapshot, string directoryPath)
    {
        Directory.CreateDirectory(directoryPath);
        var logsDir = Path.Combine(directoryPath, "logs");
        Directory.CreateDirectory(logsDir);

        var metadata = new SavedSnapshotManifest
        {
            TargetHost = snapshot.TargetHost,
            Hostname = snapshot.Hostname,
            OsInfo = snapshot.OsInfo,
            KernelInfo = snapshot.KernelInfo,
            Uptime = snapshot.Uptime,
            IpAddresses = snapshot.IpAddresses,
            ServerLocalTime = snapshot.ServerLocalTime,
            ServerUtcTime = snapshot.ServerUtcTime,
            CollectedAtLocal = snapshot.CollectedAtLocal,
            CollectedAtUtc = snapshot.CollectedAtUtc,
            ClockSkewSeconds = snapshot.ClockSkew?.TotalSeconds,
            RawSystemBaseline = snapshot.RawSystemBaseline,
            RawProcessOutput = snapshot.RawProcessOutput,
            RawSocketOutput = snapshot.RawSocketOutput,
            RawLastOutput = snapshot.RawLastOutput,
            RawLastbOutput = snapshot.RawLastbOutput,
            RawPersistenceOutput = snapshot.RawPersistenceOutput,
            RawRecentFilesOutput = snapshot.RawRecentFilesOutput,
            Files = new List<SavedLogFileMeta>()
        };

        int idx = 1;
        foreach (var file in snapshot.CollectedFiles)
        {
            string? localFileName = null;
            if (file.Found && !string.IsNullOrEmpty(file.RawContent))
            {
                var safeName = MakeSafeFileName($"{idx:D2}_{Path.GetFileName(file.RemotePath.Replace("cmd://", "cmd_"))}");
                localFileName = safeName + ".log";
                File.WriteAllText(Path.Combine(logsDir, localFileName), file.RawContent, Encoding.UTF8);
                idx++;
            }

            metadata.Files.Add(new SavedLogFileMeta
            {
                GroupId = file.GroupId,
                GroupName = file.GroupName,
                Category = file.Category,
                RemotePath = file.RemotePath,
                Found = file.Found,
                SizeBytes = file.SizeBytes,
                LastModifiedUtc = file.LastModifiedUtc,
                LineCount = file.LineCount,
                Note = file.Note,
                LocalFileName = localFileName
            });
        }

        File.WriteAllText(Path.Combine(directoryPath, "snapshot.json"), JsonSerializer.Serialize(metadata, JsonOpts), Encoding.UTF8);
    }

    public static SystemInspectionSnapshot LoadFromDirectory(string directoryPath)
    {
        var manifestPath = Path.Combine(directoryPath, "snapshot.json");
        if (File.Exists(manifestPath))
        {
            var json = File.ReadAllText(manifestPath, Encoding.UTF8);
            var manifest = JsonSerializer.Deserialize<SavedSnapshotManifest>(json, JsonOpts)
                ?? throw new InvalidDataException("snapshot.json 형식이 올바르지 않습니다.");

            var snapshot = new SystemInspectionSnapshot
            {
                TargetHost = manifest.TargetHost,
                Hostname = manifest.Hostname,
                OsInfo = manifest.OsInfo,
                KernelInfo = manifest.KernelInfo,
                Uptime = manifest.Uptime,
                IpAddresses = manifest.IpAddresses,
                ServerLocalTime = manifest.ServerLocalTime,
                ServerUtcTime = manifest.ServerUtcTime,
                CollectedAtLocal = manifest.CollectedAtLocal,
                CollectedAtUtc = manifest.CollectedAtUtc,
                ClockSkew = manifest.ClockSkewSeconds.HasValue ? TimeSpan.FromSeconds(manifest.ClockSkewSeconds.Value) : null,
                RawSystemBaseline = manifest.RawSystemBaseline,
                RawProcessOutput = manifest.RawProcessOutput,
                RawSocketOutput = manifest.RawSocketOutput,
                RawLastOutput = manifest.RawLastOutput,
                RawLastbOutput = manifest.RawLastbOutput,
                RawPersistenceOutput = manifest.RawPersistenceOutput,
                RawRecentFilesOutput = manifest.RawRecentFilesOutput
            };

            snapshot.Processes = SshForensicCollector.ParseProcesses(snapshot.RawProcessOutput);
            snapshot.Sockets = SshForensicCollector.ParseSockets(snapshot.RawSocketOutput);
            snapshot.PersistenceChecks = SshForensicCollector.AnalyzePersistence(snapshot);

            var logsDir = Path.Combine(directoryPath, "logs");
            foreach (var f in manifest.Files)
            {
                var content = "";
                if (!string.IsNullOrEmpty(f.LocalFileName))
                {
                    var fullPath = Path.Combine(logsDir, f.LocalFileName);
                    if (File.Exists(fullPath))
                        content = File.ReadAllText(fullPath, Encoding.UTF8);
                }

                snapshot.CollectedFiles.Add(new CollectedLogFile
                {
                    GroupId = f.GroupId,
                    GroupName = f.GroupName,
                    Category = f.Category,
                    RemotePath = f.RemotePath,
                    Found = f.Found,
                    SizeBytes = f.SizeBytes,
                    LastModifiedUtc = f.LastModifiedUtc,
                    LineCount = f.LineCount,
                    Note = f.Note,
                    RawContent = content
                });
            }

            return snapshot;
        }

        // Plain directory of arbitrary log files
        var files = Directory.GetFiles(directoryPath, "*.*", SearchOption.AllDirectories)
            .Where(p => !p.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
                        !p.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) &&
                        !p.EndsWith(".gz", StringComparison.OrdinalIgnoreCase) &&
                        !p.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
            .ToArray();

        return LoadFromLocalFiles(files, Path.GetFileName(directoryPath));
    }

    public static SystemInspectionSnapshot LoadFromLocalFiles(string[] filePaths, string label = "로컬 로그 분석")
    {
        var snapshot = new SystemInspectionSnapshot
        {
            TargetHost = label,
            Hostname = label,
            OsInfo = "로컬 파일 기반 분석",
            CollectedAtLocal = DateTime.Now,
            CollectedAtUtc = DateTime.UtcNow
        };

        foreach (var path in filePaths)
        {
            if (!File.Exists(path)) continue;
            var fi = new FileInfo(path);
            var content = File.ReadAllText(path, Encoding.UTF8);
            var cat = LogPathCatalog.InferCategoryFromPath(path);

            snapshot.CollectedFiles.Add(new CollectedLogFile
            {
                GroupId = "local",
                GroupName = cat.ToKoreanLabel(),
                Category = cat,
                RemotePath = path,
                Found = true,
                SizeBytes = fi.Length,
                LastModifiedUtc = fi.LastWriteTimeUtc,
                LineCount = content.Split('\n').Length,
                RawContent = content
            });
        }

        return snapshot;
    }

    private static string MakeSafeFileName(string name)
    {
        foreach (var c in Path.GetInvalidFileNameChars())
            name = name.Replace(c, '_');
        return name.Replace(' ', '_');
    }

    private class SavedSnapshotManifest
    {
        public string TargetHost { get; set; } = "";
        public string Hostname { get; set; } = "";
        public string OsInfo { get; set; } = "";
        public string KernelInfo { get; set; } = "";
        public string Uptime { get; set; } = "";
        public string IpAddresses { get; set; } = "";
        public DateTime? ServerLocalTime { get; set; }
        public DateTime? ServerUtcTime { get; set; }
        public DateTime CollectedAtLocal { get; set; }
        public DateTime CollectedAtUtc { get; set; }
        public double? ClockSkewSeconds { get; set; }
        public string RawSystemBaseline { get; set; } = "";
        public string RawProcessOutput { get; set; } = "";
        public string RawSocketOutput { get; set; } = "";
        public string RawLastOutput { get; set; } = "";
        public string RawLastbOutput { get; set; } = "";
        public string RawPersistenceOutput { get; set; } = "";
        public string RawRecentFilesOutput { get; set; } = "";
        public List<SavedLogFileMeta> Files { get; set; } = new();
    }

    private class SavedLogFileMeta
    {
        public string GroupId { get; set; } = "";
        public string GroupName { get; set; } = "";
        public LogCategory Category { get; set; }
        public string RemotePath { get; set; } = "";
        public bool Found { get; set; }
        public long SizeBytes { get; set; }
        public DateTime? LastModifiedUtc { get; set; }
        public int LineCount { get; set; }
        public string? Note { get; set; }
        public string? LocalFileName { get; set; }
    }
}
