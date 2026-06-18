import json
import requests
from collections import Counter

MODEL = "llama3:latest"
OLLAMA_URL = "http://localhost:11434/api/generate"
ALERTS_FILE = "latest_alerts.json"

# =========================
# Carregar alertas reais do Wazuh
# =========================

alerts = []

with open(ALERTS_FILE, "r", encoding="utf-8") as file:
    for line in file:
        line = line.strip()

        if not line:
            continue

        try:
            alerts.append(json.loads(line))
        except Exception:
            pass

# =========================
# Consolidar dados
# =========================

src_ips = Counter()
users = Counter()
rules = Counter()
hosts = Counter()
mitres = Counter()
mitre_techniques = Counter()
active_responses = Counter()

levels = []
timestamps = []

for alert in alerts:
    timestamp = alert.get("timestamp", "unknown")
    rule_obj = alert.get("rule", {})
    data = alert.get("data", {})

    host = alert.get("agent", {}).get("name", "unknown")
    rule = rule_obj.get("description", "unknown")
    level = rule_obj.get("level")

    src_ip = data.get("srcip", "unknown")
    user = data.get("dstuser", "unknown")

    # Caso seja active response, alguns dados ficam aninhados
    nested_alert = (
        data.get("parameters", {})
        .get("alert", {})
    )

    if src_ip == "unknown":
        src_ip = nested_alert.get("data", {}).get("srcip", "unknown")

    if user == "unknown":
        user = nested_alert.get("data", {}).get("dstuser", "unknown")

    if host == "unknown":
        host = nested_alert.get("agent", {}).get("name", "unknown")

    mitre_ids = rule_obj.get("mitre", {}).get("id", [])
    mitre_names = rule_obj.get("mitre", {}).get("technique", [])

    if not mitre_ids:
        mitre_ids = nested_alert.get("rule", {}).get("mitre", {}).get("id", [])

    if not mitre_names:
        mitre_names = nested_alert.get("rule", {}).get("mitre", {}).get("technique", [])

    command = data.get("command")
    if command:
        active_responses[command] += 1

    timestamps.append(timestamp)

    hosts[host] += 1
    rules[rule] += 1
    src_ips[src_ip] += 1
    users[user] += 1

    if level is not None:
        try:
            levels.append(int(level))
        except Exception:
            pass

    for mitre in mitre_ids:
        mitres[mitre] += 1

    for name in mitre_names:
        mitre_techniques[name] += 1

summary = {
    "total_alertas": len(alerts),
    "primeiro_evento": min(timestamps) if timestamps else "unknown",
    "ultimo_evento": max(timestamps) if timestamps else "unknown",
    "total_hosts_unicos": len(hosts),
    "total_ips_origem_unicos": len(src_ips),
    "total_usuarios_alvo_unicos": len(users),
    "hosts_afetados": hosts.most_common(10),
    "ips_origem": src_ips.most_common(10),
    "usuarios_alvo": users.most_common(10),
    "regras_disparadas": rules.most_common(10),
    "active_response": active_responses.most_common(10),
    "mitre_ids": mitres.most_common(10),
    "mitre_techniques": mitre_techniques.most_common(10),
    "maior_nivel_alerta": max(levels) if levels else "unknown"
}

# =========================
# Resumo técnico fixo
# =========================

technical_summary = f"""
Resumo técnico calculado pelo Python:

- Arquivo analisado: {ALERTS_FILE}
- Total de alertas analisados: {summary["total_alertas"]}
- Primeiro evento: {summary["primeiro_evento"]}
- Último evento: {summary["ultimo_evento"]}
- Total de hosts únicos afetados: {summary["total_hosts_unicos"]}
- Total de IPs de origem únicos: {summary["total_ips_origem_unicos"]}
- Total de usuários alvo únicos: {summary["total_usuarios_alvo_unicos"]}
- Maior nível de alerta: {summary["maior_nivel_alerta"]}

Hosts afetados:
{chr(10).join([f"- {host}: {count} evento(s)" for host, count in summary["hosts_afetados"]])}

IPs de origem:
{chr(10).join([f"- {ip}: {count} evento(s)" for ip, count in summary["ips_origem"]])}

Usuários alvo:
{chr(10).join([f"- {user}: {count} evento(s)" for user, count in summary["usuarios_alvo"]])}

Regras disparadas:
{chr(10).join([f"- {rule}: {count} evento(s)" for rule, count in summary["regras_disparadas"]])}

Active Response:
{chr(10).join([f"- {command}: {count} ocorrência(s)" for command, count in summary["active_response"]]) if summary["active_response"] else "- Não identificado nos dados"}
"""

mitre_ids_text = "\n".join(
    [f"- {mitre_id}: {count} ocorrência(s)" for mitre_id, count in summary["mitre_ids"]]
)

mitre_techniques_text = "\n".join(
    [f"- {technique}: {count} ocorrência(s)" for technique, count in summary["mitre_techniques"]]
)

# =========================
# Prompt para o Llama
# =========================

prompt = f"""
Você é um analista SOC/Blue Team.

Analise o resumo técnico abaixo:

{technical_summary}

Gere um relatório profissional em português.

Regras obrigatórias:
- Não invente informações.
- Não cite MITRE ATT&CK.
- Não assuma comprometimento.
- Não diga que houve login bem-sucedido.
- Não diga que o ataque teve êxito sem evidência.
- Use exatamente os números do resumo técnico.
- Nunca transforme contagem de eventos em quantidade de hosts, IPs ou usuários.
- Quando aparecer "evento(s)", isso significa eventos relacionados ao mesmo item.
- Utilize apenas os dados fornecidos.

Estrutura:

# Relatório de Incidente

## Classificação

## Resumo Executivo

## Evidências Observadas

## Análise do Padrão

## Severidade

## Recomendações

## Próximos Passos
"""

# =========================
# Chamada ao Ollama
# =========================

response = requests.post(
    OLLAMA_URL,
    json={
        "model": MODEL,
        "prompt": prompt,
        "stream": False
    },
    timeout=180
)

report = response.json()["response"]

# =========================
# Relatório final
# =========================

final_report = "# Resumo Técnico\n"
final_report += technical_summary
final_report += "\n\n"
final_report += report

final_report += "\n\n## MITRE ATT&CK\n"

final_report += "\n### IDs Identificados\n"
final_report += f"\n{mitre_ids_text}" if mitre_ids_text else "\n- Não identificado nos dados"

final_report += "\n\n### Técnicas Identificadas\n"
final_report += f"\n{mitre_techniques_text}" if mitre_techniques_text else "\n- Não identificado nos dados"

with open("reports/incident_report.md", "w", encoding="utf-8") as file:
    file.write(final_report)

print(final_report)
print("\nRelatório salvo em incident_report.md")