# Fundamentos de Análise de Logs e Threat Hunting (Blue Team / SOC)

Referência técnica da skill `log-investigation`. Este arquivo concentra **conceitos, critérios, padrões de anomalia, fontes de log e boas práticas**. O processo (o que o agente faz e em que ordem) está em `skills/log-investigation/SKILL.md`. Os critérios abaixo são a fonte única; a skill os aplica sem copiá-los.

---

## 1. Conceitos básicos

| Termo | Definição | Exemplo |
|-------|-----------|---------|
| **Vulnerabilidade** | Fraqueza em um sistema, configuração ou processo que pode ser explorada. | SSH com autenticação por senha e sem limite de tentativas. |
| **Ameaça** | Agente ou evento capaz de explorar uma vulnerabilidade. | Botnet que testa senhas contra servidores SSH expostos. |
| **Risco** | Combinação da probabilidade de a ameaça explorar a vulnerabilidade com o impacto resultante. | Alta chance de tentativas contra um servidor exposto, com impacto alto se a conta `root` for comprometida. |
| **Evento** | Qualquer ocorrência registrada em log. | Uma linha `Failed password`. |
| **Incidente** | Evento ou conjunto de eventos com efeito real ou provável sobre a segurança. | Sessão aberta após centenas de falhas da mesma origem. |
| **Indicador de comprometimento (IoC)** | Artefato associado a atividade maliciosa. Só é IoC quando ligado a comportamento suspeito; valor isolado é apenas artefato observado. | IP de origem que também executou comandos após login. |

### Tríade CID
- **Confidencialidade:** acesso não autorizado a dados, credenciais, tokens, chaves, PII ou segredos de negócio.
- **Integridade:** alteração não autorizada de arquivos, configurações, logs, bancos de dados, contas ou binários.
- **Disponibilidade:** degradação, bloqueio, esgotamento de recursos ou interrupção de serviços.

---

## 2. Critérios de impacto

Classifique pelo **maior** impacto aplicável entre os três pilares da tríade.

| Nível | Critérios |
|-------|-----------|
| **Baixo** | Ativo de laboratório/homologação isolado ou endpoint não crítico; conta sem privilégio elevado; sem exposição de segredos ou PII; efeito operacional mínimo ou nulo. |
| **Médio** | Ativo interno de suporte ou produção não crítica; conta padrão de usuário; exposição limitada de dados internos não sensíveis; degradação parcial, temporária e recuperável. |
| **Alto** | Ativo crítico de produção (autenticação, banco de dados, controlador de domínio, gateway/firewall, aplicação principal); conta privilegiada (`root`, `Administrator`, *service account* crítica); exposição de segredos, credenciais ou PII regulada; indisponibilidade ou adulteração severa. |

Se a criticidade do ativo não for informada, adote provisoriamente **Impacto Alto**, declare a premissa e reavalie quando o contexto for confirmado.

---

## 3. Critérios de probabilidade

Probabilidade expressa o grau de verossimilhança de que o evento seja ameaça real ou comprometimento, de comportamento esperado até comprometimento confirmado.

| Nível | Critérios |
|-------|-----------|
| **Baixa** | Origem, conta, serviço, horário e frequência compatíveis com o **baseline**, sem anomalia comportamental; ou atividade autorizada confirmada. IP interno ou conhecido com comportamento anômalo **não** reduz a probabilidade. |
| **Média** | Atividade suspeita ou anômala **sem prova de efeito ou execução maliciosa**: tentativas repetidas sem login aceito, varredura, requisição suspeita sem evidência de exploração, processo fora do padrão sem ação nociva comprovada. |
| **Alta** | Somente com evidência concreta de **execução bem-sucedida, efeito real ou mudança de estado maliciosa**: sessão autenticada de origem ou conta correlacionada ao abuso (não apenas posterior às falhas), execução de comando, exfiltração comprovada, alteração não autorizada, persistência ou C2 confirmado. |

Tentativa suspeita sem efeito ou execução confirmados permanece em **Média**, ou em **Baixa** quando um baseline benigno ou uma atividade autorizada estiverem confirmados.

---

## 4. Matriz de severidade (Probabilidade x Impacto)

| Probabilidade \ Impacto | Impacto Baixo | Impacto Médio | Impacto Alto |
| :--- | :--- | :--- | :--- |
| **Probabilidade Baixa** | Baixa | Baixa | Média |
| **Probabilidade Média** | Baixa | Média | Alta |
| **Probabilidade Alta** | Média | Alta | Crítica |

---

## 5. Catálogo de padrões de anomalia

Os sinais abaixo são **pontos de partida para detecção**, não prova isolada. Sempre correlacione e confirme o baseline.

| Padrão | Sinais no log | Evidência de sucesso a procurar | MITRE ATT&CK (sugestão) |
|--------|---------------|----------------------------------|--------------------------|
| **Força bruta (uma conta, muitas senhas)** | Linux: muitos `Failed password` / `Invalid user` da mesma origem em curto intervalo. Windows: muitos `4625` para a mesma conta. | `Accepted password/publickey` ou `4624` da mesma origem e conta, logo após as falhas. | T1110 Brute Force (T1110.001 Password Guessing) |
| ***Password spraying* (uma senha, muitas contas)** | Poucas falhas por conta, espalhadas por muitas contas, da mesma origem ou de origens relacionadas. | Login aceito em alguma das contas visadas. | T1110.003 Password Spraying |
| **Login válido suspeito** | Autenticação aceita em horário, origem ou geografia fora do baseline; logon tipo 10 (RDP) inesperado. | Comandos, novas sessões ou movimentação lateral após o login. | T1078 Valid Accounts (credencial válida em uso); T1021.001 RDP ou T1021.004 SSH somente com evidência de uso adversário do serviço, como atividade pós-login ou movimentação lateral |
| **LFI / *path traversal* (web)** | Parâmetros como `file=`, `page=`, `path=` com `../`, `..%2f`, `%2e%2e%2f`, `/etc/passwd`, `php://filter`. | Status `200` com tamanho de resposta atípico; o corpo da resposta não aparece no `access.log`, então confirme com log da aplicação ou WAF. Status `4xx/5xx` indica tentativa sem sucesso aparente. | T1190 Exploit Public-Facing Application, somente se a aplicação for acessível pela internet; em serviço interno, registre a tentativa sem esse mapeamento |
| **Varredura / reconhecimento (web)** | Rajada de requisições a caminhos inexistentes (`404`), `User-Agent` de scanner, sequência de endpoints sensíveis. | Respostas `200` em caminhos administrativos ou de configuração. | T1595 Active Scanning: T1595.002 Vulnerability Scanning (busca de vulnerabilidades ou versões) ou T1595.003 Wordlist Scanning (enumeração de caminhos por lista de nomes) |
| **Escalonamento de privilégio (Linux)** | `sudo` com `COMMAND=` incomum, `session opened for user root`, `su` inesperado, falhas de `sudo` seguidas de sucesso. | Comando privilegiado executado por conta que não o usa no baseline; criação de usuário ou alteração de `sudoers`. | T1548.003 Sudo and Sudo Caching; T1068 Exploitation for Privilege Escalation somente com indício de exploração de vulnerabilidade (por exemplo, binário SUID ou falha de kernel), não apenas uso de `sudo` |
| **Acesso a credenciais (Linux)** | `sudo` ou processo lendo `/etc/shadow` ou `/etc/passwd` (por exemplo, `COMMAND=/usr/bin/cat /etc/shadow`). | Telemetria de auditoria (`auditd`) ou saída capturada que confirme a leitura e a eventual cópia ou transmissão do conteúdo; o comando no log registra a tentativa, não o conteúdo retornado. | T1003.008 OS Credential Dumping: /etc/passwd and /etc/shadow |
| **Escalonamento e persistência (Windows)** | `4672` (privilégios especiais atribuídos) para conta inesperada; `4720` (conta criada); `4728`/`4732` (inclusão em grupo privilegiado); `4698` (tarefa agendada). | Conta criada ou adicionada a grupo privilegiado fora de mudança aprovada. | T1136.001 Create Account: Local Account (T1136.002 para conta de domínio); T1098 Account Manipulation para inclusão em grupos |
| **Execução suspeita de processo** | `4688` ou Sysmon ID `1` com linha de comando incomum, interpretador iniciado por serviço web. | Processo filho de serviço exposto, conexão de saída em seguida. | T1059 Command and Scripting Interpreter |
| **Adulteração de logs** | `1102` (log de segurança limpo), arquivos de log truncados, lacunas de horário. | Lacuna coincide com atividade suspeita. | T1070.001 Clear Windows Event Logs; T1070.002 Clear Linux or Mac System Logs |

> Confirme os IDs e nomes das técnicas na versão vigente do ATT&CK (attack.mitre.org). Se não houver evidência suficiente para um padrão, não force o mapeamento.

---

## 6. Fontes de log e guia de coleta

### Linux
- Autenticação, SSH e `sudo`: `/var/log/auth.log` (Debian/Ubuntu) ou `/var/log/secure` (RHEL/CentOS/Rocky).
- Sistema e serviços: `/var/log/syslog`, `/var/log/messages` ou `journalctl -u <serviço>`.
- Auditoria de processos e arquivos: `/var/log/audit/audit.log` (consulta com `ausearch`).

### Windows (Event Viewer ou PowerShell `Get-WinEvent`)
- Logon: `4624` (sucesso), `4625` (falha), `4634` (logoff).
- Processos: `4688` (Security) ou Sysmon ID `1`.
- Contas e grupos: `4720`, `4728`, `4732`; privilégios: `4672`; tarefas agendadas: `4698`; limpeza de log: `1102`.

### Web, proxy e WAF
- `access.log` e `error.log` do Nginx/Apache, logs de WAF/CDN e firewall de borda.
- Em ambiente com proxy ou CDN, colete também o campo de IP encaminhado e confirme se a cadeia de proxy é confiável.

### Ao pedir mais logs
Peça uma janela ampla ao redor do evento (antes e depois), com linhas completas, fuso horário e a fonte exata de cada trecho.

---

## 7. Boas práticas defensivas

- **Autenticação:** MFA em contas privilegiadas e acessos remotos; SSH por chave, com login de `root` desabilitado; limitação de tentativas (Fail2Ban, bloqueio de conta, *rate limiting*).
- **Privilégio mínimo:** contas separadas para uso administrativo; revisão periódica de grupos privilegiados e do `sudoers`.
- **Superfície de ataque:** expor apenas serviços necessários; firewall com política padrão de negação; WAF na frente de aplicações web.
- **Aplicações web:** validar e normalizar entradas de caminho de arquivo; usar lista de permissão para arquivos incluídos; manter componentes atualizados.
- **Logs:** centralizar em um SIEM, proteger contra alteração, definir retenção, sincronizar relógios por NTP em todos os ativos e **não registrar segredos nem PII** em log.
- **Detecção:** alertas para sucesso de login após muitas falhas, criação de conta privilegiada e limpeza de logs; ajustar regras com base no baseline para reduzir falsos positivos.
- **Resposta:** manter procedimento documentado (NIST SP 800-61), preservar evidências antes de remediar e registrar lições aprendidas.