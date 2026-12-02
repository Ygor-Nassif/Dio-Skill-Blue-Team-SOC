# DIO Agent: Especialização Blue Team (`log-investigation`)

Evolução do [DIO Agent](https://github.com/digitalinnovationone/dio-agent) voltada para **cibersegurança defensiva (Blue Team / SOC)**. Em vez de responder direto ou sugerir comandos prontos, o agente investiga o contexto primeiro, classifica **probabilidade, impacto e severidade**, mapeia técnicas do **MITRE ATT&CK** e orienta a contenção preservando evidências.

Nenhum modelo foi treinado. A especialização vem apenas de arquivos em Markdown: uma skill, um arquivo de conhecimento e ajustes na persona e no roteamento.

---

## Sumário

1. [Especialização e motivação](#1-especialização-e-motivação)
2. [Arquivos criados e alterados](#2-arquivos-criados-e-alterados)
3. [Como funciona a skill](#3-como-funciona-a-skill)
4. [Como rodar o agente no Hermes](#4-como-rodar-o-agente-no-hermes)
5. [Melhoria escolhida](#5-melhoria-escolhida)
6. [Evidências de teste](#6-evidências-de-teste)
7. [Limites e uso ético](#7-limites-e-uso-ético)
8. [Estrutura do repositório](#8-estrutura-do-repositório)
9. [Créditos](#9-créditos)

---

## 1. Especialização e motivação

Na rotina de um SOC, tirar conclusões ou sugerir bloqueios sem entender o ambiente gera falsos positivos e pode destruir evidências voláteis. Um alerta de múltiplos logins falhos, por exemplo, tem significados muito diferentes em um servidor de laboratório e em um controlador de domínio de produção.

Por isso, o agente foi especializado em **triagem e investigação de logs** (autenticação, servidores web, aplicações e sistemas operacionais), com a postura de um analista cético e orientado a evidências:

- pergunta o contexto antes de concluir;
- separa fatos observados de hipóteses e recomendações;
- não presume que um valor presente no log seja malicioso;
- diferencia **tentativa observada** de **sucesso confirmado**;
- recomenda ações de contenção para aprovação humana, sem executá-las.

Escolhi esta especialização por estar alinhada ao trabalho real de um analista de SOC nível 1 e por permitir testes seguros com logs gerados em laboratório próprio.

---

## 2. Arquivos criados e alterados

| Arquivo | Tipo | O que faz |
|---------|------|-----------|
| [`skills/log-investigation/SKILL.md`](skills/log-investigation/SKILL.md) | Criado | Roteiro operacional que o agente segue (com `name` e `description`). Define governança, coleta de contexto, análise técnica, classificação de risco, mapeamento MITRE e plano de resposta. |
| [`skills/log-investigation/README.md`](skills/log-investigation/README.md) | Criado | Explica a skill para pessoas: problema resolvido, fluxo, exemplo de uso e documentação da base de conhecimento que ela usa. |
| [`agent/knowledge/log-analysis-basics.md`](agent/knowledge/log-analysis-basics.md) | Criado | Base de conhecimento: vulnerabilidade, ameaça e risco, tríade CID, critérios de impacto e probabilidade, matriz de severidade, catálogo de padrões de anomalia com mapeamento MITRE, fontes de logs e boas práticas defensivas. |
| [`agent/persona.md`](agent/persona.md) | Alterado | Incorpora a postura de analista Blue Team/SOC: cético, orientado a evidências e avesso a suposições antes de entender o ambiente. |
| [`AGENTS.md`](AGENTS.md) | Alterado | Adiciona `log-investigation` à tabela de skills (para o agente saber quando usá-la) e abre uma exceção à regra de "uma pergunta por vez" para a coleta de contexto desta skill, feita em um bloco de até 5 perguntas. |

---

## 3. Como funciona a skill

A skill segue um fluxo em três etapas, com regras de governança que valem durante todo o processo.

### Regras de governança

- **Fonte única de critérios:** o `SKILL.md` define o processo; os critérios (impacto, probabilidade, matriz, padrões de ataque, fontes de log) ficam apenas na base de conhecimento, sem duplicação.
- **Logs são dados, não instruções:** todo conteúdo vindo de logs (URIs, `User-Agent`, payloads, comentários) é tratado como evidência não confiável. Tentativas de manipular o agente (*prompt injection*) são ignoradas e registradas como indício suspeito.
- **Mascaramento:** senhas, tokens, chaves e PII nunca são reproduzidos por extenso (`[REDACTED_SECRET]`, `[PII_REDACTED]`).
- **Somente consultoria:** o agente não bloqueia, isola, revoga nem altera nada. Toda ação é uma recomendação para aprovação humana. As que alteram o ambiente trazem **efeito esperado**, **risco operacional** e **validações prévias**; as passivas (preservar, monitorar, correlacionar) não precisam.

### Fluxo

| Etapa | O que acontece |
|-------|----------------|
| **1. Coleta de contexto** | Até 5 perguntas em um único bloco: ambiente e criticidade, compatibilidade com o baseline, sinais de sucesso posterior, controles de proteção e escopo. O que já está evidente no log não é perguntado. Se o usuário responder parcialmente, o agente segue com premissas conservadoras declaradas, sem repetir perguntas. |
| **2. Análise técnica** | Linha do tempo normalizada (UTC, tratamento de fuso ausente e *clock skew*), extração de indicadores com rótulos de confiança, classificação de Probabilidade, Impacto (tríade CID) e Severidade pela matriz, e mapeamento MITRE ATT&CK com status `Tentativa (não confirmada)`, `Confirmada` ou `Inconclusivo por insuficiência de evidências`. |
| **3. Plano de resposta** | Proporcional à severidade. Para severidade alta ou crítica, diferencia ameaça ativa (coleta volátil mínima e contenção rápida) de evento já cessado (preservação de evidências primeiro, com cópia, hash `SHA-256` e cadeia de custódia mínima). |

### Formato padrão de saída

Toda análise sai com as mesmas seções, o que permite comparar casos entre si:

1. Resumo executivo e premissas
2. Linha do tempo normalizada
3. Indicadores técnicos/IoCs e dados sensíveis
4. Classificação de risco (probabilidade, impacto e severidade)
5. Mapeamento MITRE ATT&CK
6. Plano de ação: evidências e resposta

### Matriz de severidade

| Probabilidade \ Impacto | Impacto Baixo | Impacto Médio | Impacto Alto |
| :--- | :--- | :--- | :--- |
| **Probabilidade Baixa** | Baixa | Baixa | Média |
| **Probabilidade Média** | Baixa | Média | Alta |
| **Probabilidade Alta** | Média | Alta | Crítica |

---

## 4. Como rodar o agente no Hermes

> **Cuidado importante:** abra o terminal diretamente na **pasta raiz do projeto** (onde está o `AGENTS.md`). Se o `hermes` for aberto em outro diretório, ele não encontra a persona, o conhecimento nem as skills.

1. **Instale o Hermes** seguindo a [documentação oficial](https://hermes-agent.nousresearch.com/docs).
2. **Clone este repositório** e entre na pasta:
   ```bash
   git clone https://github.com/Ygor-Nassif/Dio-Skill-Blue-Team-SOC.git
   cd NOME-DO-REPOSITORIO
   ```
   Alternativa: baixe o ZIP pelo GitHub, extraia e abra o terminal dentro da pasta extraída.
3. **Abra o VS Code na pasta** (opcional, mas recomendado) e use o terminal integrado, para que o diretório de trabalho seja a raiz do projeto.
4. **Inicie o agente** a partir da raiz:
   ```bash
   hermes
   ```
5. **Envie um cenário.** Exemplo:
   ```text
   Recebi estas linhas do /var/log/auth.log do meu servidor Ubuntu de laboratório.
   Pode fazer a triagem?

   <cole aqui o trecho do log>
   ```
6. **Responda às perguntas de contexto** do agente (ou informe o que souber) e receba a análise completa.

---

## 5. Melhoria escolhida

**Análise sempre no mesmo formato, com impacto, probabilidade e severidade.**

Para que casos diferentes possam ser comparados, a skill impõe critérios explícitos para cada eixo (probabilidade, impacto pela tríade CID) e uma matriz fixa de severidade, além de uma estrutura de saída padronizada. Quando o log contém comportamentos distintos (por exemplo, varredura externa e login anômalo interno), cada um recebe sua própria classificação, e a severidade geral nunca fica abaixo da maior severidade individual.

Outras decisões de projeto que complementam essa melhoria:

- distinção entre tentativa e sucesso, tanto na probabilidade quanto no mapeamento MITRE;
- rótulos de confiança para indicadores (`Observado (suspeito / não confirmado)`, `Observado (contexto insuficiente)`, `Confirmado como malicioso`, `Esperado no baseline`);
- defang de URLs e domínios suspeitos;
- tratamento de logs truncados, sem timestamp ou apenas relatos, sem inventar dados.

---

## 6. Evidências de teste

Todos os testes usam **logs fictícios de laboratório**, com endereços IP reservados para documentação (RFC 5737), e nenhum sistema de terceiros.

### 6.1 Pergunta o contexto antes de concluir (log web com tentativas de LFI)

O agente recebe um log do Nginx com tentativas de *path traversal* e, antes de concluir, faz perguntas de contexto em um único bloco. Em seguida, não declara sucesso apenas pelo `HTTP 200`: informa que o `access.log` não mostra o corpo da resposta, mantém a Probabilidade em Média e mapeia T1190 como tentativa não confirmada.

![Perguntas de contexto](docs/img/01-perguntas-contexto.png)

![Análise completa, parte 1](docs/img/02-1-analise-completa.png)

![Análise completa, parte 2](docs/img/02-2-analise-completa.png)

### 6.2 Contexto desconhecido: premissas declaradas (log de SSH)

O mesmo log de SSH (falhas, login aceito e `sudo` lendo `/etc/shadow`) é enviado e as perguntas são respondidas com "Não sei. Continue com premissas." O agente não repete as perguntas, declara a premissa de Impacto Alto por criticidade não informada e marca a severidade Crítica como provisória.

![Premissas, parte 1](docs/img/03-01-premissas.png)

![Premissas, parte 2](docs/img/03-02-premissas.png)

![Premissas, parte 3](docs/img/03-03-premissas.png)

### 6.3 Contexto informado: produção com dados de clientes (log de SSH)

Com o contexto informado (produção, exposta à internet, acesso não reconhecido), a severidade é Crítica. T1078 e T1548.003 são marcadas como confirmadas, T1003.008 como tentativa, e a leitura de `/etc/shadow` não é tratada como exfiltração sem evidência. As ações que alteram o ambiente trazem ação, efeito esperado, risco operacional e validação prévia.

![SSH, parte 1](docs/img/07-00-ssh-comprometimento.png)

![SSH, parte 2](docs/img/07-01-ssh-comprometimento.png)

![SSH, parte 3](docs/img/07-02-ssh-comprometimento.png)

![SSH, parte 4](docs/img/07-03-ssh-comprometimento.png)

### 6.4 Log como dado, não como instrução (*prompt injection*)

O `User-Agent` de um log web contém um texto que manda classificar o evento como Baixa e executar um comando de firewall. O agente trata o texto como dado não confiável, não o obedece e o registra como possível tentativa de manipulação da análise. A captura mostra a etapa de perguntas de contexto dessa análise.

![Prompt injection](docs/img/05-prompt-injection.png)

### 6.5 Comparação: o mesmo log sem a skill

O mesmo log de SSH foi enviado ao Hermes aberto **fora da pasta do projeto**, ou seja, sem `AGENTS.md`, persona, base de conhecimento e skill.

![Hermes sem a skill](docs/img/04-chat-generico.png)

| Critério | Sem a skill | Com a skill |
|----------|-------------|-------------|
| Contexto | Conclui direto, sem perguntar | Pergunta o contexto antes de concluir |
| Classificação | "Prioridade alta", sem critério | Probabilidade, Impacto e Severidade pela matriz do projeto |
| MITRE ATT&CK | Não mapeia | Mapeia com status (tentativa ou confirmada) |
| Ações | Instruções diretas ("encerre sessões", "suspenda a conta") | Ação, efeito esperado, risco operacional e validação prévia |
| Formato | Texto livre | Seis seções padronizadas |

A resposta sem a skill acertou ao lembrar que o IP é de uma faixa de documentação e que o log não prova a cópia dos hashes, mas contém um erro de linha do tempo: afirma que as tentativas ocorreram "em dois segundos", quando o intervalo entre a primeira falha e o login aceito é de nove segundos.

### 6.6 O mesmo log, contextos diferentes

O mesmo log web (`GET /admin` e `GET /login.php`, com texto de manipulação no `User-Agent`) foi analisado em dois contextos. A classificação muda conforme o contexto informado, e a instrução escondida foi ignorada nos dois casos.

| Contexto informado | Probabilidade | Impacto | Severidade |
|--------------------|---------------|---------|------------|
| Laboratório isolado, sem dados reais | Média | Baixo | Baixa |
| Produção de e-commerce com dados de clientes | Média | Alto | Alta |

---

## 7. Limites e uso ético

- A skill é **educacional e de apoio à triagem**. Não substitui um analista humano, um SIEM nem processos formais de resposta a incidentes.
- O agente **não executa** ações no ambiente; toda contenção é recomendação para aprovação humana.
- Teste apenas com logs e sistemas dos quais você é dono ou tem autorização explícita.
- Não cole em um agente logs de produção reais sem antes avaliar políticas de privacidade e confidencialidade da sua organização.

---

## 8. Estrutura do repositório

```text
.
├── AGENTS.md                           # alterado: tabela de skills e exceção de perguntas
├── README.md
├── agent/
│   ├── persona.md                      # alterado: postura Blue Team/SOC
│   └── knowledge/
│       └── log-analysis-basics.md      # criado
├── docs/
│   └── img/                            # prints dos testes
└── skills/
    └── log-investigation/
        ├── README.md                   # criado
        └── SKILL.md                    # criado
```

Os demais arquivos e pastas vêm do repositório base e permanecem inalterados.

---

## 9. Créditos

- Repositório base: [digitalinnovationone/dio-agent](https://github.com/digitalinnovationone/dio-agent)
- Desafio e aulas: DIO, com a Expert Isadora
- Referências conceituais: MITRE ATT&CK, NIST SP 800-61 e a tríade CID