"""Analisa um log de autenticação e sinaliza possível força bruta.

Projeto de estudo (Blue Team/SOC): lê um arquivo de texto com uma tentativa
de login por linha, conta falhas por IP/usuário e detecta IPs com muitas
falhas numa janela curta de tempo — o padrão clássico de força bruta.

Uso:
    python src/soc_log_analyzer.py data/auth-exemplo.log
    python src/soc_log_analyzer.py data/auth-exemplo.log --json
    python src/soc_log_analyzer.py data/auth-exemplo.log --limite 5 --janela 10

Formato de cada linha (campos separados por espaço):
    2026-12-29T08:15:00 user=admin ip=203.0.113.10 result=failed
result deve ser "success" ou "failed". Linhas vazias, comentários (#) e
linhas fora do formato são ignoradas e contadas no relatório.
"""

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta

LINHA = re.compile(
    r"^(?P<quando>\S+)\s+user=(?P<usuario>\S+)\s+ip=(?P<ip>\S+)\s+"
    r"result=(?P<resultado>success|failed)$"
)


def parse_linha(linha):
    """Retorna dict com quando/usuario/ip/resultado, ou None se inválida."""
    casamento = LINHA.match(linha.strip())
    if not casamento:
        return None
    try:
        quando = datetime.fromisoformat(casamento.group("quando"))
    except ValueError:
        return None
    return {
        "quando": quando,
        "usuario": casamento.group("usuario"),
        "ip": casamento.group("ip"),
        "resultado": casamento.group("resultado"),
    }


def carregar_eventos(caminho):
    eventos = []
    ignoradas = 0
    with open(caminho, encoding="utf-8") as arquivo:
        for linha in arquivo:
            texto = linha.strip()
            if not texto or texto.startswith("#"):
                continue
            evento = parse_linha(texto)
            if evento is None:
                ignoradas += 1
            else:
                eventos.append(evento)
    eventos.sort(key=lambda e: e["quando"])
    return eventos, ignoradas


def detectar_forca_bruta(eventos, limite=5, janela_minutos=10):
    """IPs com pelo menos `limite` falhas dentro de qualquer janela.

    Janela deslizante: para cada falha, conta quantas falhas do mesmo IP
    aconteceram nos `janela_minutos` seguintes. Retorna um alerta por IP,
    com o maior número de falhas encontrado numa janela.
    """
    falhas_por_ip = defaultdict(list)
    for evento in eventos:
        if evento["resultado"] == "failed":
            falhas_por_ip[evento["ip"]].append(evento)

    alertas = []
    janela = timedelta(minutes=janela_minutos)
    for ip, falhas in falhas_por_ip.items():
        maior = 0
        inicio_maior = None
        for i, falha in enumerate(falhas):
            fim = falha["quando"] + janela
            na_janela = sum(1 for f in falhas[i:] if f["quando"] <= fim)
            if na_janela > maior:
                maior = na_janela
                inicio_maior = falha["quando"]
        if maior >= limite:
            usuarios = sorted({f["usuario"] for f in falhas})
            alertas.append({
                "ip": ip,
                "falhas_na_janela": maior,
                "janela_minutos": janela_minutos,
                "inicio": inicio_maior.isoformat(),
                "usuarios_alvo": usuarios,
                "falhas_total": len(falhas),
            })
    alertas.sort(key=lambda a: a["falhas_na_janela"], reverse=True)
    return alertas


def analisar(eventos, ignoradas=0, limite=5, janela_minutos=10):
    falhas = [e for e in eventos if e["resultado"] == "failed"]
    sucessos = [e for e in eventos if e["resultado"] == "success"]
    return {
        "total_eventos": len(eventos),
        "linhas_ignoradas": ignoradas,
        "sucessos": len(sucessos),
        "falhas": len(falhas),
        "top_ips_falha": dict(
            Counter(e["ip"] for e in falhas).most_common(5)),
        "top_usuarios_falha": dict(
            Counter(e["usuario"] for e in falhas).most_common(5)),
        "alertas_forca_bruta": detectar_forca_bruta(
            eventos, limite=limite, janela_minutos=janela_minutos),
    }


def relatorio_markdown(resumo):
    linhas = [
        "# Relatório de autenticação",
        "",
        f"- Eventos analisados: **{resumo['total_eventos']}** "
        f"(linhas ignoradas: {resumo['linhas_ignoradas']})",
        f"- Sucessos: **{resumo['sucessos']}** · "
        f"Falhas: **{resumo['falhas']}**",
        "",
        "## IPs com mais falhas",
    ]
    linhas += [f"- {ip}: {qtd}"
               for ip, qtd in resumo["top_ips_falha"].items()] or ["- nenhum"]
    linhas += ["", "## Usuários com mais falhas"]
    linhas += [f"- {usuario}: {qtd}" for usuario, qtd
               in resumo["top_usuarios_falha"].items()] or ["- nenhum"]
    linhas += ["", "## Alertas de possível força bruta"]
    if resumo["alertas_forca_bruta"]:
        for alerta in resumo["alertas_forca_bruta"]:
            linhas.append(
                f"- ⚠️ **{alerta['ip']}**: {alerta['falhas_na_janela']} "
                f"falhas em {alerta['janela_minutos']} min a partir de "
                f"{alerta['inicio']} (usuários alvo: "
                f"{', '.join(alerta['usuarios_alvo'])}; "
                f"total de falhas do IP: {alerta['falhas_total']})")
    else:
        linhas.append("- nenhum alerta no período")
    return "\n".join(linhas)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", help="arquivo de log de autenticação")
    parser.add_argument("--limite", type=int, default=5,
                        help="falhas na janela para alertar (padrão: 5)")
    parser.add_argument("--janela", type=int, default=10,
                        help="janela em minutos (padrão: 10)")
    parser.add_argument("--json", action="store_true",
                        help="imprime o resumo em JSON em vez de Markdown")
    args = parser.parse_args(argv)

    eventos, ignoradas = carregar_eventos(args.log)
    resumo = analisar(eventos, ignoradas, limite=args.limite,
                      janela_minutos=args.janela)
    print(json.dumps(resumo, ensure_ascii=False, indent=2)
          if args.json else relatorio_markdown(resumo))
    return 0


if __name__ == "__main__":
    sys.exit(main())
