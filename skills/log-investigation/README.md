# Skill: `log-investigation`

Especializa o agente para atuar como analista de **Blue Team / SOC** na análise de logs de autenticação (SSH), servidores web (Apache e Nginx), aplicações e Windows (Event Viewer).

## Qual problema ela resolve

Em vez de sugerir bloqueios ou diagnósticos sem entender o cenário, o agente conduz uma triagem baseada em evidências:

1. **Pergunta o contexto antes de concluir.** Faz até 5 perguntas em um único bloco (ambiente e criticidade, baseline, sinais de sucesso, controles de proteção e escopo), sem perguntar o que já está evidente no log. Se o usuário responder só em parte, segue com premissas conservadoras declaradas.
2. **Analisa e correlaciona.** Normaliza a linha do tempo, procura padrões como força bruta, LFI e escalonamento de privilégio, e diferencia **tentativa observada** de **sucesso confirmado**.
3. **Classifica o risco.** Atribui Probabilidade, Impacto (tríade CID) e Severidade pela matriz do projeto e mapeia técnicas do MITRE ATT&CK.
4. **Recomenda sem executar.** Orienta preservação de evidências e contenção para aprovação humana. As ações que alteram o ambiente trazem efeito esperado, risco operacional e validação prévia.

## Arquivos

| Arquivo | Função |
|---------|--------|
| `skills/log-investigation/SKILL.md` | O **processo** que o agente segue: regras defensivas, três etapas e formato de saída. |
| `agent/knowledge/log-analysis-basics.md` | Os **critérios** que o agente consulta: conceitos, impacto, probabilidade, matriz de severidade, padrões de anomalia, fontes de log e boas práticas. |
| `agent/persona.md` | Postura de analista Blue Team/SOC: cético e orientado a evidências. |
| `AGENTS.md` | Linha na tabela de skills, para o agente saber quando usá-la. |

### Divisão de responsabilidades

Os critérios de classificação existem em um só lugar, a base de conhecimento; o `SKILL.md` apenas os aplica. O `SKILL.md` diz **o que fazer e em que ordem** e manda ler a base de conhecimento antes da análise. O `log-analysis-basics.md` diz **com quais critérios classificar** e **o que procurar nos logs**. Assim, ajustar um critério não exige reescrever o processo.

## Base de conhecimento: `log-analysis-basics.md`

| Seção | Conteúdo | Usado em |
|-------|----------|----------|
| 1. Conceitos básicos | Vulnerabilidade, ameaça, risco, evento, incidente, IoC e tríade CID | Toda a análise |
| 2. Critérios de impacto | Níveis Baixo, Médio e Alto | Classificação de risco |
| 3. Critérios de probabilidade | Níveis Baixa, Média e Alta, com a distinção entre tentativa e sucesso | Classificação de risco |
| 4. Matriz de severidade | Probabilidade x Impacto, de Baixa a Crítica | Classificação de risco |
| 5. Catálogo de padrões de anomalia | Sinais no log, evidência de sucesso e técnica MITRE sugerida para cada padrão | Correlação e mapeamento MITRE |
| 6. Fontes de log e guia de coleta | Linux, Windows e Web/Proxy/WAF | Análise de relato sem log e pedidos de mais logs |
| 7. Boas práticas defensivas | Autenticação, privilégio mínimo, superfície de ataque, logging e detecção | Recomendações de resposta |

### Como manter a base de conhecimento

1. Altere critérios apenas no `log-analysis-basics.md`. O `SKILL.md` deve continuar apontando para ele, sem copiar valores.
2. Para cobrir um novo padrão (por exemplo, SQL Injection em logs web), adicione uma linha ao catálogo da seção 5 com sinais, evidência de sucesso e técnica MITRE.
3. Confira os IDs de técnicas na versão vigente do ATT&CK (attack.mitre.org).
4. Mantenha o texto curto e factual. Regras de comportamento do agente pertencem ao `SKILL.md` ou à persona.
5. Depois de qualquer alteração, teste a skill com um cenário de laboratório.

## Exemplo de uso

1. Abra o terminal na pasta raiz do projeto (onde está o `AGENTS.md`) e inicie o `hermes`.
2. Envie um trecho de log, por exemplo falhas repetidas de login SSH seguidas de um acesso aceito da mesma origem ou conta, gerados no seu laboratório.
3. Responda às perguntas de contexto do agente, ou informe o que souber.
4. Receba a análise no formato padrão: resumo e premissas, linha do tempo, indicadores, classificação de risco, mapeamento MITRE ATT&CK e plano de ação.

## Limites

- Ferramenta educacional e de apoio à triagem; não substitui um analista humano, um SIEM nem processos formais de resposta a incidentes.
- O agente não executa ações no ambiente; toda contenção é recomendação para aprovação humana.
- Os níveis de impacto e probabilidade são uma convenção deste projeto, e os sinais do catálogo são pontos de partida para detecção, não prova isolada.
- Use apenas logs e sistemas próprios ou com autorização explícita.