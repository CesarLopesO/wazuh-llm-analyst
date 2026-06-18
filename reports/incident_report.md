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


Relatório de Incidente

**Classificação**: Atenção Elevada (nível 10)

**Resumo Executivo**

Entre as horas 03:31 e 04:36 de 17 de junho de 2026, o sistema detectou uma atividade suspeita relacionada a 100 eventos em um arquivo de alertas. Os dados indicam que houve afetação de apenas um host (target-vm) e dois IPs de origem únicos.

**Evidências Observadas**

A análise dos dados revela que os principais eventos foram:

* Autenticação falhou: 47 eventos
* Tentativa de acesso ao sistema por brute force: 7 eventos
* Falha na autenticação do usuário: 12 eventos
* Máximo número de tentativas de autenticação excedido: 6 eventos

Além disso, foram detectados 7 eventos relacionados à resposta ativa (add e delete).

**Análise do Padrão**

A análise dos dados sugere que houve uma atividade maliciosa direcionada a um host específico (target-vm). A tentativa de acesso por brute force e a falha na autenticação do usuário podem indicar uma tentativa de invasão. Além disso, a presença de eventos relacionados à resposta ativa pode sugerir que o atacante tentou bypassar as defesas do sistema.

**Severidade**

A severidade desse incidente é considerada elevada devido ao alto número de eventos suspeitos e à possibilidade de invasão do sistema.

**Recomendações**

* Realizar uma investigação mais aprofundada para determinar a origem da atividade maliciosa.
* Implementar medidas de segurança adicionais para proteger o host afetado (target-vm).
* Revisar as configurações de autenticação e firewall para prevenir futuras tentativas de acesso não autorizadas.

**Próximos Passos**

* Continuar monitorando os logs para detectar qualquer outra atividade suspeita.
* Realizar um relatório mais detalhado sobre o incidente para documentação e melhoria da resposta.

## MITRE ATT&CK

### IDs Identificados

- T1110.001: 59 ocorrência(s)
- T1021.004: 47 ocorrência(s)
- T1110: 33 ocorrência(s)

### Técnicas Identificadas

- Password Guessing: 59 ocorrência(s)
- SSH: 47 ocorrência(s)
- Brute Force: 33 ocorrência(s)