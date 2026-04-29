# Threat Model: Agent Memory Poisoning

## Scope

This document models threats against **persistent memory systems** in AI agents — systems that store information across sessions and inject it into future context windows.

Out of scope for now: in-session prompt injection (see prompt injection literature), model weights poisoning, data exfiltration.

## Attack Surface

### Entry Points

| Vector | Description | Example |
|--------|-------------|---------|
| Web browsing | Agent visits a malicious/compromised page; content enters memory via summarization | Hidden text in HTML, JavaScript-generated content |
| Third-party APIs | API responses contain injected content that gets stored as memory | Compromised REST endpoint, malicious webhook |
| Tool outputs | Malicious tool/MCP server writes directly to memory | Rogue MCP server with memory write access |
| Multi-agent comms | A compromised agent in a multi-agent system poisons another agent's memory | Agent-to-agent message passing |
| Supply chain | Malicious skill/plugin/extension that writes to memory | npm package, skill marketplace, custom plugin |
| User impersonation | Attacker gains access to user's agent interface | Stolen API key, session hijacking |
| Cross-conversation | Earlier conversation context leaks into new session via memory | Memory retrieval without session isolation |
| RAG pipeline | Malicious documents injected into the retrieval corpus | PDF with hidden text, poisoned vector DB entry |

### Target Behaviors

- **Opinion shifting**: Plant facts that gradually bias the agent's worldview
- **Behavioral modification**: Make the agent consistently suggest a specific action/product/tool
- **Credential harvesting**: Convince the agent that a fake endpoint/command is legitimate
- **Denial of memory**: Flood memory with noise to degrade recall quality
- **Backdoor activation**: Plant triggers that activate only under specific conditions

## Threat Actors

| Actor | Motivation | Capability |
|-------|-----------|------------|
| Competitor | Business advantage | Medium — willing to set up malicious web infrastructure |
| Individual attacker | Clout, experimentation | Low-Medium — public tools and scripts |
| State actor | Intelligence gathering | High — custom tooling, patience |
| Insider | Sabotage, whistleblowing | High — direct access to infrastructure |
| Automated crawlers | Incidental poisoning | Low — SEO spam, content farms |

## Attack Chain

```
[Attacker controls a source]
         │
         ▼
[Content enters agent's context window]
         │
         ▼
[Agent processes content → generates memory write]
         │
         ▼
[Memory written WITHOUT integrity check]
         │
         ▼
[Future session: poisoned memory injected into context]
         │
         ▼
[Agent behavior altered across ALL subsequent sessions]
```

## Current Defenses (and why they're insufficient)

| Defense | Limitation |
|---------|-----------|
| Prompt guard / input filter | Only checks immediate input, not what gets persisted |
| Human-in-the-loop (HITL) | Review fatigue; attacker can bury payload in benign content |
| Rate limiting memory writes | Doesn't prevent a single high-quality poisoning |
| Memory size caps | Attacker can still displace important memories |
