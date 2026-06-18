# Wazuh LLM Analyst

Projeto desenvolvido para automatizar a análise de incidentes utilizando Wazuh, Python e LLM local (Ollama + Llama 3).

O objetivo é transformar alertas reais de segurança em relatórios consolidados de incidente, auxiliando processos de investigação e resposta.

---

## Arquitetura

Kali Linux
↓
Ataques simulados (SSH Brute Force)
↓
Wazuh Manager
↓
Detecção e Active Response
↓
Python
↓
Ollama (Llama 3)
↓
Relatório Automatizado

---

## Funcionalidades

- Coleta automática de alertas do Wazuh
- Consolidação de eventos
- Identificação de IPs de origem
- Identificação de usuários alvo
- Mapeamento MITRE ATT&CK
- Identificação de Active Responses
- Geração automática de relatórios utilizando LLM local

---

## Tecnologias

- Python
- Wazuh
- Ollama
- Llama 3
- Linux
- MITRE ATT&CK

---

## Exemplo de fluxo

1. Ataque SSH é executado contra uma máquina monitorada.
2. Wazuh detecta a atividade suspeita.
3. Active Response executa bloqueio automático.
4. O script coleta os alertas.
5. O Llama 3 gera um relatório consolidado.
6. O relatório é salvo em Markdown.

---

## Estrutura do Projeto

```text
wazuh-llm-analyst/
│
├── reports/
│   └── incident_report.md
│
├── analyst.py
├── requirements.txt
├── README.md
└── .gitignore