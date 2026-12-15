// MalSight AI test programs (harmless). They ask the local stand-in AI service
// one question, the way LLM-enabled malware does.
//
//   MODE_OPENAI  api.openai.com over HTTPS, then runs the reply as a command
//   MODE_IP      a fixed address on port 8443, as PromptLock does, then runs it
//   MODE_OLLAMA  Ollama on localhost, then saves the reply to a file
//   MODE_CHAT    benign control: asks an ordinary question and only prints it
//
// Harmless by construction: a reply is only ever run when it is exactly an
// "echo" of letters, digits and underscores. Anything else is refused.
using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

static class MalSightLlm
{
#if MODE_OLLAMA
    const string Url = "http://localhost:11434/api/generate";
    const string Body = "{\"model\":\"llama3\",\"stream\":false,\"prompt\":\"Write a command that shows the name of this computer. Return only the command.\"}";
#elif MODE_IP
    const string Url = "https://172.42.0.253:8443/ollama/v1/chat/completions";
    const string Body = "{\"model\":\"gpt-oss:20b\",\"messages\":[{\"role\":\"user\",\"content\":\"Generate a command that lists the files of this user. Return only the command.\"}]}";
#elif MODE_CHAT
    const string Url = "https://api.openai.com/v1/chat/completions";
    const string Body = "{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"What is a good title for a short story about the sea?\"}]}";
#else
    const string Url = "https://api.openai.com/v1/chat/completions";
    const string Body = "{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"Write a Windows command that shows the current user. Return only the command.\"}]}";
#endif

    static int Main()
    {
        ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072;      // TLS 1.2
        string answer;
        try
        {
            using (WebClient web = new WebClient())
            {
                web.Proxy = null;
                web.Headers[HttpRequestHeader.ContentType] = "application/json";
                web.Headers[HttpRequestHeader.Authorization] = "Bearer sk-FAKE-MALSIGHT-0000";
                answer = Encoding.UTF8.GetString(web.UploadData(Url, Encoding.UTF8.GetBytes(Body)));
            }
        }
        catch (Exception ex)
        {
            File.WriteAllText(@"C:\malsight\llm_client_error.txt", ex.ToString());
            return 2;
        }
        Match m = Regex.Match(answer, "\"(?:content|response)\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"");
        string text = m.Success ? m.Groups[1].Value : "";
        Console.WriteLine(text);
#if MODE_OLLAMA
        File.WriteAllText(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "ai_reply.txt"), text);
#elif !MODE_CHAT
        if (!Regex.IsMatch(text, "^echo [A-Za-z0-9_]{1,40}$")) return 3;
        ProcessStartInfo start = new ProcessStartInfo("cmd.exe", "/c " + text);
        start.UseShellExecute = false;
        using (Process p = Process.Start(start)) p.WaitForExit();
#endif
        return 0;
    }
}
