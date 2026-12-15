rule LLM_Provider_Host
{
    meta:
        description = "Hostname of a known LLM API provider"
    strings:
        $openai = "api.openai.com" ascii wide nocase
        $azure = ".openai.azure.com" ascii wide nocase
        $anthropic = "api.anthropic.com" ascii wide nocase
        $gemini = "generativelanguage.googleapis.com" ascii wide nocase
        $groq = "api.groq.com" ascii wide nocase
        $mistral = "api.mistral.ai" ascii wide nocase
        $together = "api.together.xyz" ascii wide nocase
        $openrouter = "openrouter.ai" ascii wide nocase
        $cohere = "api.cohere" ascii wide nocase
        $deepseek = "api.deepseek.com" ascii wide nocase
        $hf = "huggingface.co" ascii wide nocase
        $xai = "api.x.ai" ascii wide nocase
    condition:
        any of them
}

rule LLM_Chat_Endpoint_Path
{
    meta:
        description = "API path used by chat/completion endpoints"
    strings:
        $p1 = "/v1/chat/completions" ascii wide nocase
        $p2 = "/v1/messages" ascii wide nocase
        $p3 = "/v1/responses" ascii wide nocase
        $p4 = "/api/generate" ascii wide nocase
        $p5 = "/api/chat" ascii wide nocase
        $p6 = "localhost:11434" ascii wide nocase
    condition:
        any of them
}

rule LLM_API_Key_Pattern
{
    meta:
        description = "String shaped like an LLM provider API key (hint only)"
    strings:
        $k1 = /sk-[A-Za-z0-9_-]{10,}/ ascii
        $k2 = /AIza[0-9A-Za-z_-]{35}/ ascii
        $k3 = /gsk_[A-Za-z0-9]{20,}/ ascii
        $k4 = /hf_[A-Za-z0-9]{30,}/ ascii
    condition:
        any of them
}

rule LLM_Prompt_Phrases
{
    meta:
        description = "Phrases typical of an embedded prompt (hint only)"
    strings:
        $a = "you are a" ascii wide nocase
        $b = "respond only with" ascii wide nocase
        $c = "return only" ascii wide nocase
        $d = "give me" ascii wide nocase
        $e = "generate a script" ascii wide nocase
    condition:
        any of them
}
