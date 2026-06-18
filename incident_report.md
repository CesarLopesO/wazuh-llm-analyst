# Resumo Técnico

Resumo técnico calculado pelo Python:

- Arquivo analisado: latest_alerts.json
- Total de alertas analisados: 100
- Primeiro evento: 2026-06-17T03:31:13.242+0000
- Último evento: 2026-06-17T04:36:25.712+0000
- Total de hosts únicos afetados: 1
- Total de IPs de origem únicos: 2
- Total de usuários alvo únicos: 2
- Maior nível de alerta: 10

Hosts afetados:
- target-vm: 100 evento(s)

IPs de origem:
- 192.168.56.1: 92 evento(s)
- unknown: 8 evento(s)

Usuários alvo:
- target-vm: 92 evento(s)
- unknown: 8 evento(s)

Regras disparadas:
- sshd: authentication failed.: 47 evento(s)
- PAM: User login failed.: 12 evento(s)
- sshd: brute force trying to get access to the system. Authentication failed.: 7 evento(s)
- Host Blocked by firewall-drop Active Response: 7 evento(s)
- Host Unblocked by firewall-drop Active Response: 7 evento(s)
- Maximum authentication attempts exceeded.: 6 evento(s)
- syslog: User authentication failure.: 6 evento(s)
- syslog: User missed the password more than one time: 6 evento(s)
- Systemd: Service exited due to a failure.: 2 evento(s)

Active Response:
- add: 7 ocorrência(s)
- delete: 7 ocorrência(s)


**Relatório de Incidente**

**Classificação**: Incidente de Segurança Reportado (ISR)

**Resumo Executivo**: Este relatório apresenta as principais informações sobre um incidente de segurança relatado no sistema em 17 de junho de 2026. Foram analisados 100 eventos relacionados a alertas de segurança.

**Evidências Observadas**

* O arquivo "latest_alerts.json" foi analisado e contém 100 eventos registrados entre as horas 03:31:13 e 04:36:25.
* Foi observado um único host afetado, denominado "target-vm", com 100 eventos relacionados.
* Duas IPs de origem únicas foram identificadas: 192.168.56.1 (92 eventos) e unknown (8 eventos).
* Dois usuários alvo únicos foram encontrados: target-vm (92 eventos) e unknown (8 eventos).

**Análise do Padrão**

A análise dos dados revela que o padrão de atividade é caracterizado por uma elevada frequência de eventos relacionados a tentativas de autenticação falhadas e ataques de força bruta ao sistema. As regras disparadas incluem:
* sshd: authentication failed.: 47 eventos
* PAM: User login failed.: 12 eventos
* sshd: brute force trying to get access to the system. Authentication failed.: 7 eventos
* Outras regras foram observadas, totalizando 100 eventos.

**Severidade**: A severidade do incidente é considerável devido à frequência e ao padrão de ataques detectados.

**Recomendações**

* Realizar uma análise mais aprofundada dos logs para identificar possíveis motivos por trás da atividade suspeita.
* Implementar medidas adicionais de segurança, como autenticação multi-fator e firewalling mais robusto.
* Monitorar ativamente o sistema para detectar eventuais novas ameaças.

**Próximos Passos**

* Continuar a monitorar os logs para detectar possíveis novas atividades suspeitas.
* Implementar as recomendações sugeridas no relatório.
* Realizar uma avaliação mais ampla da segurança do sistema para identificar eventuais vulnerabilidades ou brechas.

## MITRE ATT&CK

### IDs Identificados

- T1110.001: 59 ocorrência(s)
- T1021.004: 47 ocorrência(s)
- T1110: 33 ocorrência(s)

### Técnicas Identificadas

- Password Guessing: 59 ocorrência(s)
- SSH: 47 ocorrência(s)
- Brute Force: 33 ocorrência(s)