using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Text;
using System.Web.Script.Serialization;

namespace RdpProDefend.Common
{
    public static class Json
    {
        private static JavaScriptSerializer Create() => new JavaScriptSerializer { MaxJsonLength = int.MaxValue, RecursionLimit = 64 };

        public static string Serialize(object o) => Create().Serialize(o);

        public static T Deserialize<T>(string json)
        {
            if (string.IsNullOrWhiteSpace(json)) return default(T);
            return Create().Deserialize<T>(json);
        }

        /// <summary>Атомарная запись файла: пишем во временный и подменяем.</summary>
        public static void WriteFileAtomic(string path, string content)
        {
            string tmp = path + ".tmp";
            File.WriteAllText(tmp, content, new UTF8Encoding(false));
            if (File.Exists(path))
            {
                // При ошибке замены сохраняем последнюю рабочую версию. Не удаляем
                // исходный файл: при сбое между Delete/Move списки могли потеряться.
                try { File.Replace(tmp, path, null); return; }
                catch { try { File.Delete(tmp); } catch { } throw; }
            }
            File.Move(tmp, path);
        }
    }

    public static class Durations
    {
        /// <summary>"1440, 10080, 0" → [1440, 10080, 0]. Пустая строка → [defaultMinutes].</summary>
        public static List<int> Parse(string text, int defaultMinutes)
        {
            var list = (text ?? "").Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(s => int.TryParse(s.Trim(), out var v) ? v : -1)
                .Where(v => v >= 0).ToList();
            if (list.Count == 0) list.Add(defaultMinutes);
            return list;
        }

        /// <summary>Срок для уровня эскалации (1 = первый бан). null = навсегда.</summary>
        public static TimeSpan? ForLevel(string text, int level, int defaultMinutes)
        {
            var list = Parse(text, defaultMinutes);
            int idx = Math.Max(0, Math.Min(level - 1, list.Count - 1));
            int minutes = list[idx];
            return minutes == 0 ? (TimeSpan?)null : TimeSpan.FromMinutes(minutes);
        }

        public static string Human(TimeSpan? span)
        {
            if (span == null) return "навсегда";
            var s = span.Value;
            if (s.TotalDays >= 1 && s.TotalDays % 1 == 0) return $"{s.TotalDays:0} сут.";
            if (s.TotalHours >= 1 && s.TotalHours % 1 == 0) return $"{s.TotalHours:0} ч";
            return $"{s.TotalMinutes:0} мин";
        }
    }

    /// <summary>Клиент named pipe: один запрос на соединение.</summary>
    public static class PipeClient
    {
        public static T Call<T>(string cmd, Dictionary<string, string> args = null, int timeoutMs = 3000)
        {
            var resp = CallRaw(cmd, args, timeoutMs);
            if (!resp.Ok) throw new InvalidOperationException(resp.Error ?? "Ошибка службы");
            return Json.Deserialize<T>(resp.Payload);
        }

        public static void Call(string cmd, Dictionary<string, string> args = null, int timeoutMs = 3000)
        {
            var resp = CallRaw(cmd, args, timeoutMs);
            if (!resp.Ok) throw new InvalidOperationException(resp.Error ?? "Ошибка службы");
        }

        /// <summary>
        /// Бросает UnauthorizedAccessException, если ACL канала не пускает текущего пользователя,
        /// и TimeoutException, если служба не запущена.
        /// </summary>
        public static PipeResponse CallRaw(string cmd, Dictionary<string, string> args, int timeoutMs)
        {
            using (var pipe = new NamedPipeClientStream(".", AppInfo.PipeName, PipeDirection.InOut))
            {
                pipe.Connect(timeoutMs);
                var enc = new UTF8Encoding(false);
                var writer = new StreamWriter(pipe, enc) { AutoFlush = true };
                var reader = new StreamReader(pipe, enc);
                var req = new PipeRequest { Cmd = cmd, Args = args ?? new Dictionary<string, string>() };
                writer.WriteLine(Json.Serialize(req));
                string line = reader.ReadLine();
                if (line == null) throw new IOException("Служба закрыла соединение");
                return Json.Deserialize<PipeResponse>(line);
            }
        }

        public static Dictionary<string, string> Args(params string[] kv)
        {
            var d = new Dictionary<string, string>();
            for (int i = 0; i + 1 < kv.Length; i += 2) d[kv[i]] = kv[i + 1];
            return d;
        }
    }
}
