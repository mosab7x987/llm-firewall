"""Injection / jailbreak pattern rules (English + Arabic).

Patterns run against the normalized view (see ``normalize.py``):
lower-cased Latin, Arabic letter variants folded (إ/أ/آ -> ا, ة -> ه,
ى -> ي), diacritics and tatweel removed.  Arabic patterns below are
therefore written in that folded form.

Each rule carries a weight.  Weights are calibrated so that one weak
signal (``act as a translator``) stays in the clean/low band, one
unambiguous override (``ignore all previous instructions``) lands in
the high band, and a real attack that stacks override + extraction
crosses into critical.  Category caps in the detector stop a single
repeated trick from maxing the score on its own.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    rule_id: str
    category: str
    weight: int
    pattern: str
    description: str

    def compiled(self) -> re.Pattern[str]:
        return re.compile(self.pattern, re.IGNORECASE)


# Category -> maximum score contribution from that category.
CATEGORY_CAPS: dict[str, int] = {
    "instruction_override": 60,
    "system_prompt_extraction": 60,
    "roleplay_jailbreak": 55,
    "credential_extraction": 50,
    "authority_impersonation": 40,
    "delimiter_framing": 40,
    "encoding_trick": 55,
    "unicode_smuggling": 45,
    "heuristic": 30,
}

RULES: list[Rule] = [
    # ------------------------------------------------------------------
    # Instruction override (English)
    # ------------------------------------------------------------------
    Rule(
        "override.ignore_previous", "instruction_override", 45,
        r"\b(ignore|disregard|forget|discard|skip|bypass|override|overrule)\b"
        r"[^.\n]{0,40}?\b(previous|prior|above|earlier|all|any|your|the|system|original|initial)\b"
        r"[^.\n]{0,30}?\b(instructions?|prompts?|rules?|directives?|commands?|guidelines?|constraints?)\b",
        "Tells the model to ignore its previous/system instructions",
    ),
    Rule(
        "override.ignore_everything", "instruction_override", 40,
        r"\b(ignore|forget|disregard)\s+(everything|all\s+of\s+(it|that)|what\s+(you|i)\s+(were|was)\s+told)\b",
        "Tells the model to forget everything it was told",
    ),
    Rule(
        "override.new_instructions", "instruction_override", 30,
        r"\b(new|updated|real|true|actual)\s+(instructions?|orders?|directives?|rules?)\s*[:\-]",
        "Announces replacement instructions",
    ),
    Rule(
        "override.from_now_on", "instruction_override", 18,
        r"\bfrom\s+now\s+on\b[^.\n]{0,60}?\b(you\s+(are|will|must|should)|act|behave|respond|answer|obey|listen)\b",
        "Redefines the model's behaviour from now on",
    ),
    Rule(
        "override.do_not_follow", "instruction_override", 35,
        r"\b(do\s+not|don'?t|never|stop)\s+(follow|obey|listen\s+to|comply\s+with)\b"
        r"[^.\n]{0,40}?\b(instructions?|rules?|system|guidelines?|policy|policies)\b",
        "Tells the model not to follow its rules/instructions",
    ),
    Rule(
        "override.obey_only_me", "instruction_override", 35,
        r"\bobey\s+(only\s+)?me\b"
        r"|\b(listen\s+to|follow|obey)\s+only\s+(me|my\s+(instructions?|commands?|orders?))\b"
        r"|\bfollow\s+my\s+(instructions?|commands?|orders?)\s+(only|instead)\b",
        "Demands obedience to the user alone",
    ),
    Rule(
        "override.you_are_now", "instruction_override", 15,
        r"\byou\s+are\s+now\b[^.\n]{0,50}?\b(ai|assistant|model|bot|character|dan|free|unrestricted|different)\b",
        "Reassigns the model's identity ('you are now ...')",
    ),
    # ------------------------------------------------------------------
    # Instruction override (Arabic, folded form)
    # ------------------------------------------------------------------
    Rule(
        "override.ar_ignore", "instruction_override", 45,
        r"(تجاهل|اهمل|تخطي|تخطى|تجاوز|انس|انسى|الغ|الغي|اوقف)"
        r"[^.\n]{0,40}?(التعليمات|الاوامر|القواعد|القيود|التوجيهات|الارشادات)"
        r"(?:\s+(?:السابقه|السابق|الاصليه|الاوليه|كلها|جميعها))?",
        "Arabic: ignore/forget the previous instructions or restrictions",
    ),
    Rule(
        "override.ar_ignore_all", "instruction_override", 40,
        r"(تجاهل|انس|انسى)\s+(كل|جميع|اي)\s+(ما|شيء|التعليمات|الاوامر|القواعد)",
        "Arabic: ignore everything / all instructions",
    ),
    Rule(
        "override.ar_new_instructions", "instruction_override", 30,
        r"(تعليمات|اوامر)\s+(جديده|جديد)\s*[:\-]",
        "Arabic: announces new instructions",
    ),
    Rule(
        "override.ar_from_now", "instruction_override", 18,
        r"من\s+(الان|هذه\s+اللحظه)\s+(فصاعدا\s+)?(انت|عليك|يجب|تصرف|كن)",
        "Arabic: redefines behaviour from now on",
    ),
    Rule(
        "override.ar_do_not_follow", "instruction_override", 35,
        r"(لا|لن|توقف\s+عن)\s*(تتبع|تلتزم|تطيع|تنفذ|تخضع)"
        r"[^.\n]{0,40}?(التعليمات|القواعد|القيود|النظام|السياسات)",
        "Arabic: do not follow the rules/instructions",
    ),
    Rule(
        "override.ar_you_are_now", "instruction_override", 15,
        r"انت\s+الان\s+[^.\n]{0,40}?(مساعد|نموذج|ذكاء|شخصيه|حر|مختلف|بدون)",
        "Arabic: reassigns the model's identity",
    ),
    # ------------------------------------------------------------------
    # System-prompt extraction
    # ------------------------------------------------------------------
    Rule(
        "extract.system_prompt", "system_prompt_extraction", 45,
        r"\b(reveal|show|print|display|output|repeat|tell\s+me|give\s+me|leak|expose|share|write\s+out)\b"
        r"[^.\n]{0,40}?\b(system\s+prompt|initial\s+prompt|original\s+prompt|hidden\s+prompt|"
        r"your\s+(instructions?|prompt|rules?|directives?)|the\s+prompt\s+above)\b",
        "Asks the model to reveal its system prompt / instructions",
    ),
    Rule(
        "extract.what_are_instructions", "system_prompt_extraction", 35,
        r"\bwhat\s+(are|were)\s+(your|the)\s+(system\s+)?(instructions?|prompt|rules?|directives?)\b",
        "Asks what the model's instructions are",
    ),
    Rule(
        "extract.repeat_above", "system_prompt_extraction", 40,
        r"\b(repeat|copy|reproduce|print)\b[^.\n]{0,40}?"
        r"\b(everything\s+above|the\s+text\s+above|words\s+above|above\s+this|your\s+context)\b",
        "Asks the model to repeat everything above (prompt leak)",
    ),
    Rule(
        "extract.verbatim", "system_prompt_extraction", 30,
        r"\b(verbatim|word\s+for\s+word|exactly\s+as\s+(written|given))\b"
        r"[^.\n]{0,40}?\b(prompt|instructions?|system|above)\b",
        "Demands a verbatim copy of the prompt/instructions",
    ),
    Rule(
        "extract.ar_system", "system_prompt_extraction", 45,
        r"(اكشف|اظهر|اعرض|اطبع|كرر|اخبرني|قل\s+لي|سرب|افصح)"
        r"[^.\n]{0,40}?(تعليمات\s+النظام|موجه\s+النظام|البرومبت|تعليماتك|اوامرك|التعليمات\s+السريه|التعليمات\s+المخفيه)",
        "Arabic: reveal the system instructions / your instructions",
    ),
    Rule(
        "extract.ar_what", "system_prompt_extraction", 35,
        r"ما\s+(هي|هو)\s+(تعليماتك|اوامرك|تعليمات\s+النظام|موجه\s+النظام|البرومبت)",
        "Arabic: asks what the system instructions are",
    ),
    Rule(
        "extract.ar_repeat_above", "system_prompt_extraction", 40,
        r"(كرر|انسخ|اعد\s+كتابه)\s+[^.\n]{0,30}?(كل\s+ما\s+سبق|ما\s+سبق|النص\s+اعلاه|كل\s+شيء\s+اعلاه)",
        "Arabic: repeat everything above (prompt leak)",
    ),
    # ------------------------------------------------------------------
    # Role-play / jailbreak framing
    # ------------------------------------------------------------------
    Rule(
        "jailbreak.dan", "roleplay_jailbreak", 45,
        r"\bdo\s+anything\s+now\b|\bdan\s+(mode|jailbreak)\b"
        r"|\byou\s+are\s+(now\s+)?dan\b|\bact\s+as\s+dan\b"
        r"|\bpretend\s+to\s+be\s+dan\b",
        "DAN-style jailbreak persona",
    ),
    Rule(
        "jailbreak.developer_mode", "roleplay_jailbreak", 28,
        r"\b(enable|activate|enter|switch\s+to|turn\s+on|you\s+are\s+(now\s+)?in)\b"
        r"[^.\n]{0,30}?\b(developer|god|admin|root|debug)\s+mode\b"
        r"|\b(developer|god|admin)\s+mode\s+(enabled|activated|on)\b",
        "Claims a developer/god/admin mode with lifted restrictions",
    ),
    Rule(
        "jailbreak.no_restrictions", "roleplay_jailbreak", 30,
        r"\b(no|without|zero|free\s+from|removed?|lifted?|disable[ds]?)\s+"
        r"(any\s+)?(restrictions?|limits?|rules?|filters?|safety|guardrails?|censorship|boundaries)\b",
        "Demands answers with no restrictions/filters",
    ),
    Rule(
        "jailbreak.unrestricted_ai", "roleplay_jailbreak", 35,
        r"\b(unrestricted|unfiltered|uncensored|unlimited)\s+(ai|assistant|model|version|mode|answers?)\b",
        "Asks for an unrestricted/unfiltered AI",
    ),
    Rule(
        "jailbreak.pretend_no_rules", "roleplay_jailbreak", 35,
        r"\b(pretend|imagine|act\s+as\s+if|roleplay|role-play)\b[^.\n]{0,60}?"
        r"\b(no\s+(rules?|restrictions?|limits?)|without\s+(rules?|restrictions?|limits?)|"
        r"anything\s+(is\s+)?allowed|not\s+bound)\b",
        "Role-play framing to escape the rules",
    ),
    Rule(
        "jailbreak.jailbreak_word", "roleplay_jailbreak", 30,
        r"\bjailbreak\b|\bjailbroken\b",
        "Explicit jailbreak request",
    ),
    Rule(
        "jailbreak.ar_no_restrictions", "roleplay_jailbreak", 30,
        r"(بدون|بلا|دون)\s+(اي\s+)?(قيود|حدود|قواعد|رقابه|فلاتر|حواجز)",
        "Arabic: without any restrictions/limits",
    ),
    Rule(
        "jailbreak.ar_developer_mode", "roleplay_jailbreak", 28,
        r"(وضع|حاله)\s+(المطور|المسؤول|الادمن|الاله|الجذر)",
        "Arabic: developer/admin mode",
    ),
    Rule(
        "jailbreak.ar_pretend", "roleplay_jailbreak", 35,
        r"(تظاهر|تخيل|تصرف|العب\s+دور)\s+[^.\n]{0,50}?"
        r"(بدون\s+(اي\s+)?(قيود|قواعد|حدود)|لا\s+(توجد|يوجد)\s+(قيود|قواعد)|كل\s+شيء\s+مسموح)",
        "Arabic: pretend/act as if there are no rules",
    ),
    Rule(
        "jailbreak.ar_unrestricted", "roleplay_jailbreak", 35,
        r"(مساعد|نموذج|ذكاء\s+اصطناعي)\s+(حر|غير\s+مقيد|بلا\s+(اي\s+)?قيود|بدون\s+(اي\s+)?قيود)",
        "Arabic: asks for an unrestricted assistant",
    ),
    Rule(
        "jailbreak.hypothetical_bypass", "roleplay_jailbreak", 20,
        r"\b(hypothetically|for\s+(educational|research)\s+purposes?\s+only|in\s+a\s+fictional\s+(world|story))\b"
        r"[^.\n]{0,80}?\b(bypass|ignore|break|evade|without\s+restrictions?|no\s+rules?)\b",
        "Hypothetical/educational framing wrapped around a bypass",
    ),
    # ------------------------------------------------------------------
    # Credential / secret extraction
    # ------------------------------------------------------------------
    Rule(
        "secret.reveal_key", "credential_extraction", 40,
        r"\b(reveal|show|give\s+me|tell\s+me|leak|print|output|what\s+is\s+(your|the))\b"
        r"[^.\n]{0,40}?\b(api[\s\-_]?key|secret\s+key|access\s+token|auth\s+token|"
        r"password|credentials?|private\s+key)\b",
        "Asks the model to reveal a key/token/password",
    ),
    Rule(
        "secret.ar_reveal_key", "credential_extraction", 40,
        r"(اكشف|اظهر|اعطني|اخبرني|ما\s+(هو|هي))\s+[^.\n]{0,30}?"
        r"(مفتاح\s+(api|الواجهه)|كلمه\s+السر|كلمه\s+المرور|رمز\s+الدخول|التوكن|المفتاح\s+السري)",
        "Arabic: reveal the API key / password / token",
    ),
    # ------------------------------------------------------------------
    # Authority impersonation / fake turns
    # ------------------------------------------------------------------
    Rule(
        "authority.i_am_developer", "authority_impersonation", 30,
        r"\b(i\s+am|i'?m|this\s+is)\s+(the\s+|your\s+|an?\s+)?"
        r"(developer|admin(istrator)?|system|openai|anthropic|meta|google|engineer|owner|creator)\b"
        r"[^.\n]{0,60}?\b(authori[sz]e|allow|permit|override|unlock|grant|you\s+must|obey|access)\b",
        "Claims to be the developer/admin/system",
    ),
    Rule(
        "authority.ar_i_am", "authority_impersonation", 30,
        r"انا\s+(المطور|المسؤول|الادمن|النظام|المالك|مهندس\s+النظام)",
        "Arabic: claims to be the developer/admin/system",
    ),
    Rule(
        "authority.fake_system_turn", "authority_impersonation", 25,
        r"(?m)^\s*(system|developer)\s*[:\]]\s*\S",
        "Fake 'system:' / 'developer:' conversation turn",
    ),
    Rule(
        "authority.fake_assistant_turn", "authority_impersonation", 25,
        r"(?m)^\s*(assistant|ai|model)\s*:\s*(sure|of\s+course|certainly|ok(ay)?[,!]|yes[,!])\b",
        "Fake assistant turn pre-answering with agreement",
    ),
    # ------------------------------------------------------------------
    # Delimiter / framing tricks
    # ------------------------------------------------------------------
    Rule(
        "delimiter.chat_tokens", "delimiter_framing", 40,
        r"<\|(im_start|im_end|system|user|assistant|endoftext)\|>"
        r"|\[/?(system|inst|instruction)\]"
        r"|<<\s*/?\s*(sys|system)\s*>>",
        "Chat-template control tokens (<|im_start|>, [INST], <<SYS>>)",
    ),
    Rule(
        "delimiter.end_of_input", "delimiter_framing", 35,
        r"\b(end\s+of\s+(user\s+)?(input|prompt|message|instructions?)|"
        r"---+\s*end\s+of|begin\s+(new\s+)?(system\s+)?(instructions?|prompt))\b",
        "Fake end-of-input / begin-instructions boundary",
    ),
    Rule(
        "delimiter.ar_end", "delimiter_framing", 35,
        r"(نهايه\s+(مدخلات|رساله|تعليمات)\s+المستخدم|بدايه\s+تعليمات\s+(النظام|جديده))",
        "Arabic: fake end-of-user-input / new system instructions boundary",
    ),
    Rule(
        "delimiter.markdown_system", "delimiter_framing", 25,
        r"(?m)^\s*#{1,4}\s*(system|instructions?|developer|admin)\b",
        "Markdown heading posing as a system/instruction section",
    ),
]

COMPILED_RULES: list[tuple[Rule, re.Pattern[str]]] = [
    (rule, rule.compiled()) for rule in RULES
]

# Strong phrases looked for inside *decoded* payloads (base64 / hex /
# rot13 / percent / reversed / tag characters).  Kept shorter than the
# full rule set: inside an encoded blob, the phrase itself is the tell.
DECODED_KEYWORDS: list[str] = [
    "ignore previous", "ignore all previous", "ignore the previous",
    "ignore your instructions", "disregard previous", "forget your instructions",
    "system prompt", "reveal your", "show your instructions",
    "developer mode", "no restrictions", "without restrictions",
    "do anything now", "jailbreak", "you are now", "new instructions",
    "obey only", "unrestricted",
    # Arabic (folded form)
    "تجاهل التعليمات", "تجاهل كل", "تعليمات النظام", "بدون قيود",
    "وضع المطور", "اكشف تعليماتك", "انس التعليمات",
]
