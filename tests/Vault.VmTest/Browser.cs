using System.Diagnostics;
using System.Net.Http;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json.Nodes;

namespace Vault.VmTest;

/// <summary>用浏览器自带的“自动化接口”操作真的火狐或谷歌：开网页、下载、上传。用单独的临时用户资料，不碰原来的。</summary>
internal sealed class Browser : IDisposable
{
    public bool Fox { get; }
    public string Name => Fox ? "火狐" : "谷歌";
    private readonly Process _p;
    private readonly ClientWebSocket _ws = new();
    private readonly SemaphoreSlim _one = new(1);
    private int _id;
    private string _target = ""; // 谷歌：会话号；火狐：网页号

    private string _profile = "";
    /// <summary>关掉时把临时用户资料也删掉。暂停续传要重开同一份，就不删。</summary>
    public bool Tidy;
    /// <summary>不打招呼直接结束，像浏览器崩溃或断电那样。</summary>
    public void Crash() { try { _p.Kill(entireProcessTree: true); _p.WaitForExit(8000); } catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception) { } }
    private Browser(bool fox, Process p) { Fox = fox; _p = p; }

    public static Browser Start(bool fox, string exe, string profile, string downloadDir, string firstPage)
    {
        Directory.CreateDirectory(profile);
        int port;
        using (var l = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0)) { l.Start(); port = ((System.Net.IPEndPoint)l.LocalEndpoint).Port; }
        string js(string s) => "\"" + s.Replace("\\", "\\\\") + "\"";
        string[] args;
        if (fox)
        {
            File.WriteAllText(Path.Combine(profile, "user.js"), string.Join("\n", new[]
            {
                $"user_pref(\"browser.download.dir\", {js(downloadDir)});", "user_pref(\"browser.download.folderList\", 2);", "user_pref(\"browser.download.useDownloadDir\", true);",
                "user_pref(\"browser.download.always_ask_before_handling_new_types\", false);", "user_pref(\"browser.helperApps.neverAsk.saveToDisk\", \"application/octet-stream\");",
                "user_pref(\"browser.shell.checkDefaultBrowser\", false);", "user_pref(\"browser.aboutwelcome.enabled\", false);", "user_pref(\"datareporting.policy.dataSubmissionEnabled\", false);",
                "user_pref(\"termsofuse.bypassNotification\", true);", "user_pref(\"browser.startup.homepage_override.mstone\", \"ignore\");", "user_pref(\"app.update.enabled\", false);", "user_pref(\"browser.safebrowsing.downloads.enabled\", false);",
                "user_pref(\"remote.active-protocols\", 1);", "user_pref(\"network.proxy.type\", 0);",
            }));
            args = ["-no-remote", "-profile", profile, "--remote-debugging-port", port.ToString(), firstPage];
        }
        else
        {
            var pref = Path.Combine(profile, "Default", "Preferences");
            Directory.CreateDirectory(Path.GetDirectoryName(pref)!);
            if (!File.Exists(pref)) File.WriteAllText(pref, $"{{\"download\":{{\"default_directory\":{js(downloadDir)},\"prompt_for_download\":false,\"directory_upgrade\":true}},\"safebrowsing\":{{\"enabled\":false}},\"profile\":{{\"default_content_setting_values\":{{\"automatic_downloads\":1}}}}}}");
            args = [$"--user-data-dir={profile}", $"--remote-debugging-port={port}", "--no-first-run", "--no-default-browser-check", "--do-not-de-elevate", "--disable-search-engine-choice-screen", "--no-proxy-server", .. Extra, firstPage];
        }
        var si = new ProcessStartInfo(exe, args) { UseShellExecute = false, RedirectStandardError = true, RedirectStandardOutput = true };
        if (fox) si.Environment["MOZ_REMOTE_ALLOW_SYSTEM_ACCESS"] = "1"; // 只对这个测试用的火狐：让测试能按它的“暂停”“继续”
        var b = new Browser(fox, Process.Start(si)!) { _profile = profile };
        b._p.OutputDataReceived += (_, _) => { }; b._p.ErrorDataReceived += (_, _) => { }; b._p.BeginErrorReadLine(); b._p.BeginOutputReadLine();
        try { b.Attach(port, firstPage).GetAwaiter().GetResult(); return b; }
        catch { b.Dispose(); throw; }
    }
    public static string[] Extra = [];

    private async Task Attach(int port, string page)
    {
        var until = DateTime.UtcNow.AddSeconds(60);
        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(3) };
        if (Fox)
        {
            while (true)
            {
                var ws = new ClientWebSocket(); ws.Options.Proxy = null;
                try { using var t = new CancellationTokenSource(3000); await ws.ConnectAsync(new Uri($"ws://127.0.0.1:{port}/session"), t.Token); _fox = ws; break; }
                catch (Exception) when (DateTime.UtcNow < until) { ws.Dispose(); await Task.Delay(500); }
            }
            await Send("session.new", new() { ["capabilities"] = new JsonObject() });
        }
        else
        {
            string url;
            while (true)
            {
                try { url = JsonNode.Parse(await http.GetStringAsync($"http://127.0.0.1:{port}/json/version"))!["webSocketDebuggerUrl"]!.GetValue<string>(); break; }
                catch (Exception) when (DateTime.UtcNow < until) { await Task.Delay(500); }
            }
            _ws.Options.Proxy = null;
            await _ws.ConnectAsync(new Uri(url), default);
        }
        _http = page[..page.LastIndexOf('/')];
        while (true)
        {
            var hit = Fox
                ? (await Send("browsingContext.getTree", []))["contexts"]!.AsArray().FirstOrDefault(c => c!["url"]!.GetValue<string>() == page)?["context"]
                : (await Send("Target.getTargets", []))["targetInfos"]!.AsArray().FirstOrDefault(c => c!["url"]!.GetValue<string>() == page)?["targetId"];
            if (hit != null)
            {
                _target = Fox ? hit.GetValue<string>() : (await Send("Target.attachToTarget", new() { ["targetId"] = hit.GetValue<string>(), ["flatten"] = true }))["sessionId"]!.GetValue<string>();
                // 网页地址有了，内容不一定已经出来。等到页面上的东西都在，再开始点
                while (Eval("document.readyState+(document.getElementById('f')?'!':'')") != "complete!")
                {
                    if (DateTime.UtcNow > until) throw new InvalidOperationException("测试网页一直没加载完");
                    await Task.Delay(300);
                }
                await Task.Delay(1000);
                return;
            }
            if (DateTime.UtcNow > until) throw new InvalidOperationException("浏览器开了，但测试网页没出来");
            await Task.Delay(500);
        }
    }
    private ClientWebSocket? _fox;
    private string _http = "";

    private async Task<JsonObject> Send(string method, JsonObject args, bool page = false)
    {
        var ws = _fox ?? _ws;
        await _one.WaitAsync();
        try
        {
            using var t = new CancellationTokenSource(60_000);
            int id = ++_id;
            var m = new JsonObject { ["id"] = id, ["method"] = method, ["params"] = args };
            if (page) m["sessionId"] = _target;
            await ws.SendAsync(Encoding.UTF8.GetBytes(m.ToJsonString()), WebSocketMessageType.Text, true, t.Token);
            var buf = new byte[1 << 16];
            while (true)
            {
                using var ms = new MemoryStream();
                WebSocketReceiveResult r;
                do { r = await ws.ReceiveAsync(buf, t.Token); if (r.MessageType == WebSocketMessageType.Close) throw new IOException("浏览器断开了"); ms.Write(buf, 0, r.Count); } while (!r.EndOfMessage);
                var o = JsonNode.Parse(ms.ToArray())!.AsObject();
                if (o["id"]?.GetValue<int>() != id) continue; // 别的通知，不管
                if (o["error"] is { } e) throw new InvalidOperationException($"{Name}不肯做 {method}：{(e is JsonObject eo ? eo["message"] : o["message"])}");
                return o["result"]!.AsObject();
            }
        }
        finally { _one.Release(); }
    }

    /// <summary>点一个下载链接。谷歌要“真的用鼠标点”，不然它会当成网页自己乱下，第二个起就拦住问人。</summary>
    public void Download(string url)
    {
        var u = JsonValue.Create(url)!.ToJsonString();
        if (Fox) { Eval($"(()=>{{const a=document.createElement('a');a.href={u};document.body.append(a);a.click();a.remove();return 'ok'}})()"); return; }
        Eval($"(()=>{{let a=document.getElementById('dl');if(!a){{a=document.createElement('a');a.id='dl';a.textContent='下载';a.style.cssText='position:fixed;left:0;top:0;width:200px;height:200px;background:#cde;z-index:9';document.body.append(a)}}a.href={u};return 'ok'}})()");
        foreach (var t in new[] { "mouseMoved", "mousePressed", "mouseReleased" })
            Send("Input.dispatchMouseEvent", new() { ["type"] = t, ["x"] = 80, ["y"] = 80, ["button"] = t == "mouseMoved" ? "none" : "left", ["clickCount"] = t == "mouseMoved" ? 0 : 1 }, true).GetAwaiter().GetResult();
    }

    private string Eval(string js)
    {
        if (Fox)
        {
            var r = Send("script.evaluate", new() { ["expression"] = js, ["target"] = new JsonObject { ["context"] = _target }, ["awaitPromise"] = true, ["userActivation"] = true }).GetAwaiter().GetResult();
            return r["type"]!.GetValue<string>() == "success" ? r["result"]!["value"]?.ToString() ?? "" : "出错：" + r["exceptionDetails"]?["text"];
        }
        var c = Send("Runtime.evaluate", new() { ["expression"] = js, ["awaitPromise"] = true, ["userGesture"] = true, ["returnByValue"] = true }, true).GetAwaiter().GetResult();
        return c["exceptionDetails"] is { } x ? "出错：" + (x["exception"]?["description"] ?? x["text"]) : c["result"]!["value"]?.ToString() ?? "";
    }

    /// <summary>暂停或继续最近那个下载。返回空表示没做成。谷歌：真的去按“下载内容”页上的按钮；火狐：做的事和按它自己的“暂停”“继续”一样。</summary>
    public string PauseOrResume(bool resume)
    {
        if (Fox)
        {
            var top = Send("browsingContext.getTree", new() { ["moz:scope"] = "chrome" }).GetAwaiter().GetResult()["contexts"]!.AsArray()[0]!["context"]!.GetValue<string>();
            var js = "(async()=>{const {Downloads}=ChromeUtils.importESModule('resource://gre/modules/Downloads.sys.mjs');const l=await (await Downloads.getList(Downloads.ALL)).getAll();const d=l[l.length-1];if(!d)return '?列表是空的';"
                + (resume ? "if(!d.stopped)return '?本来就在下';if(!d.hasPartialData)return '?半截的没留住';d.start().catch(()=>{});return '继续'" : "if(d.stopped)return '?已经停了';await d.cancel();return d.hasPartialData?'暂停':'?暂停后半截的没留住'") + "})()";
            for (int i = 0; i < 20; i++)
            {
                var r = Send("script.evaluate", new() { ["expression"] = js, ["target"] = new JsonObject { ["context"] = top }, ["awaitPromise"] = true }).GetAwaiter().GetResult();
                var v = r["type"]!.GetValue<string>() == "success" ? r["result"]!["value"]?.ToString() ?? "?" : "?出错：" + r["exceptionDetails"]?["text"];
                if (!v.StartsWith('?')) return v;
                LastButtons = v; Thread.Sleep(500);
            }
            return "";
        }
        var t = Send("Target.createTarget", new() { ["url"] = "chrome://downloads" }).GetAwaiter().GetResult()["targetId"]!.GetValue<string>();
        var old = _target;
        try
        {
            _target = Send("Target.attachToTarget", new() { ["targetId"] = t, ["flatten"] = true }).GetAwaiter().GetResult()["sessionId"]!.GetValue<string>();
            var want = resume ? "^(resume|retry|继续|恢复|重试)" : "^(pause|暂停)";
            for (int i = 0; i < 20; i++)
            {
                // 按钮藏在一层层“影子”里，逐层找；只认按钮上的字
                var r = Eval($"(()=>{{const out=[];const walk=n=>{{for(const e of n.querySelectorAll('*')){{if(e.shadowRoot)walk(e.shadowRoot);if(/BUTTON/.test(e.tagName)&&e.getClientRects().length)out.push(e)}}}};walk(document);const b=out.find(e=>/{want}/i.test((e.textContent.trim()||e.title||e.getAttribute('aria-label')||'')));const m=out.find(e=>/^(more actions|更多)/i.test(e.title||e.getAttribute('aria-label')||''));if(!b&&m)m.click();if(b){{const n=b.textContent.trim()||b.title||b.getAttribute('aria-label');b.click();return n}}return '?'+out.map(e=>(e.textContent.trim()||e.title||e.getAttribute('aria-label')||e.id)).join('|')}})()");
                if (!r.StartsWith('?')) return r;
                LastButtons = r; Thread.Sleep(500);
            }
            return "";
        }
        finally { _target = old; try { Send("Target.closeTarget", new() { ["targetId"] = t }).GetAwaiter().GetResult(); } catch (Exception) { } }
    }
    public string LastButtons = "";

    /// <summary>在网页上选中这个文件，真的上传给本机小网站。返回 "ok" 或出错原因。</summary>
    public string Upload(string path, string tag)
    {
        try
        {
            if (Fox)
            {
                var n = Send("script.evaluate", new() { ["expression"] = "document.getElementById('f')", ["target"] = new JsonObject { ["context"] = _target }, ["awaitPromise"] = false }).GetAwaiter().GetResult()["result"]!["sharedId"]!.GetValue<string>();
                Send("input.setFiles", new() { ["context"] = _target, ["element"] = new JsonObject { ["sharedId"] = n }, ["files"] = new JsonArray(path) }).GetAwaiter().GetResult();
            }
            else
            {
                var o = Send("Runtime.evaluate", new() { ["expression"] = "document.getElementById('f')" }, true).GetAwaiter().GetResult()["result"]!["objectId"]!.GetValue<string>();
                Send("DOM.setFileInputFiles", new() { ["objectId"] = o, ["files"] = new JsonArray(path) }, true).GetAwaiter().GetResult();
            }
            return Eval($"(async()=>{{const f=document.getElementById('f').files[0];if(!f)return '没选上文件';try{{const b=await f.arrayBuffer();const r=await fetch('/up/{tag}',{{method:'POST',body:b}});return r.ok?'ok':'网站没收到'}}catch(e){{return '读不了：'+e.name}}}})()");
        }
        catch (Exception e) when (e is InvalidOperationException or IOException or WebSocketException) { return "读不了：" + e.Message; }
    }

    /// <summary>只结束自己打开的这一个浏览器，不动用户原来开着的。</summary>
    public void Dispose()
    {
        try { if (_p.HasExited) { } else if (_fox != null) Send("browser.close", []).Wait(5000); else if (_ws.State == WebSocketState.Open) Send("Browser.close", []).Wait(5000); } catch (Exception) { }
        try { if (!_p.WaitForExit(8000)) _p.Kill(entireProcessTree: true); } catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception) { }
        _ws.Dispose(); _fox?.Dispose(); _p.Dispose();
        for (int i = 0; Tidy && i < 5; i++) try { Directory.Delete(_profile, true); break; } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Thread.Sleep(500); }
    }
}
