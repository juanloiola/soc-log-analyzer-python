# SOC Log Analyzer (Python)

[![CI](https://github.com/juanloiola/soc-log-analyzer-python/actions/workflows/ci.yml/badge.svg)](https://github.com/juanloiola/soc-log-analyzer-python/actions/workflows/ci.yml)

> Projeto de estudo, defensivo, construído para praticar fundamentos de
> Blue Team/SOC. Não é uma ferramenta profissional de detecção e os dados de
> exemplo são fictícios.

Analisa um log de autenticação em texto e sinaliza o padrão clássico de
**força bruta**: um mesmo IP acumulando muitas falhas de login numa janela
curta de tempo. Além do alerta, o relatório mostra os IPs e usuários com
mais falhas — o tipo de primeira triagem que um analista SOC faz ao olhar um
log de autenticação.

## Como executar

Requer Python 3.10+ (só biblioteca padrão, sem instalar nada).

```bash
python src/soc_log_analyzer.py data/auth-exemplo.log
python src/soc_log_analyzer.py data/auth-exemplo.log --json
python src/soc_log_analyzer.py data/auth-exemplo.log --limite 5 --janela 10
python -m unittest discover tests
```

`--limite` é o número de falhas que dispara o alerta e `--janela` é a janela
em minutos (padrões: 5 falhas em 10 minutos).

Saída esperada com o exemplo: 11 eventos, 3 sucessos, 8 falhas e **1 alerta**
para o IP `203.0.113.10`, com 7 falhas em menos de 6 minutos mirando os
usuários admin, root, juan e suporte. O login legítimo da maria e o erro de
digitação do juan (1 falha e depois sucesso) não geram alerta.

## Formato do log

Uma tentativa por linha:

```text
2026-12-29T08:15:00 user=admin ip=203.0.113.10 result=failed
```

`result` é `success` ou `failed`. Linhas vazias, comentários (`#`) e linhas
fora do formato são ignoradas e contadas no relatório — log real sempre tem
ruído, e o programa não pode quebrar por causa dele.

## Como a detecção funciona

Para cada IP, o programa olha as falhas em ordem e, a partir de cada uma,
conta quantas outras falhas do mesmo IP aconteceram dentro da janela
(janela deslizante). Se alguma janela atingir o limite, gera um alerta com o
IP, a quantidade de falhas, o início da rajada e os usuários alvo. Falhas
espalhadas ao longo do dia não alertam: o que caracteriza força bruta é a
concentração no tempo.

## O que pratiquei

- Parsing de log com expressões regulares (`re`) e `datetime`
- Agrupamento com `collections.Counter` e `defaultdict`
- Janela deslizante para detecção por concentração temporal
- CLI com `argparse`, saída em Markdown ou JSON
- Testes automatizados com `unittest`, incluindo o caso "não alertar"

## Próximos passos

- [ ] Ler logs reais de outros formatos (ex.: `auth.log` do Linux/SSH)
- [ ] Alertar também sucesso logo após rajada de falhas do mesmo IP
- [ ] Exportar alertas em CSV para abrir numa planilha/SIEM de estudo
