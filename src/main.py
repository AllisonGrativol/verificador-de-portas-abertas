#!/usr/bin/env python3
"""Verificador de Portas Abertas — ferramenta educacional de cibersegurança.

Verifica, com um connect scan TCP simples, quais portas estão abertas em um
computador PRÓPRIO ou em laboratório autorizado, para você entender quais
serviços estão expostos e fechar o que não deveria estar acessível.

USO ÉTICO OBRIGATÓRIO: use somente em máquinas suas ou com autorização
expressa e documentada do responsável. Verificar portas de terceiros sem
permissão pode violar termos de uso e a legislação aplicável. Por isso:
localhost (127.0.0.1, localhost, ::1) é permitido direto, mas qualquer host
externo exige a flag ``--autorizado`` (ou confirmação interativa digitando
AUTORIZADO). O modo ``--simular`` não usa rede e serve para estudar.

Somente biblioteca padrão do Python 3.10+. Nenhuma dependência externa.
"""

from __future__ import annotations

import argparse
import csv
import errno
import io
import ipaddress
import json
import re
import socket
import sys
from pathlib import Path

# Portas TCP comuns em inventário defensivo: porta -> nome conhecido do serviço.
PORTAS_COMUNS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "smb",
    993: "imaps", 995: "pop3s", 3306: "mysql", 3389: "rdp",
    5432: "postgresql", 5900: "vnc", 6379: "redis", 8080: "http-alt",
    8443: "https-alt", 27017: "mongodb",
}

# Recomendações defensivas quando uma porta sensível aparece aberta.
RECOMENDACOES = {
    21: "FTP transmite dados sem criptografia; prefira SFTP/FTPS ou feche a porta.",
    23: "Telnet é inseguro (texto puro); desative e use SSH.",
    445: "SMB exposto é alvo comum; restrinja à rede local via firewall.",
    3306: "Banco de dados MySQL exposto; restrinja o acesso a IPs confiáveis.",
    3389: "RDP exposto sofre ataques de força bruta; use VPN e senha forte com MFA.",
    5432: "Banco de dados PostgreSQL exposto; restrinja o acesso a IPs confiáveis.",
    5900: "VNC exposto permite controle remoto; use VPN e autenticação forte.",
    6379: "Redis exposto pode ficar sem autenticação; feche ou exija senha e TLS.",
    27017: "MongoDB exposto; exija autenticação e restrinja a rede.",
    22: "SSH aberto: use chave pública, desative login por senha e do root.",
    80: "HTTP sem criptografia; redirecione para HTTPS quando possível.",
}

# Limite razoável: ferramenta de inventário pontual, não varredura massiva.
MAX_PORTAS = 256

# Portas fictícias abertas no modo --simular (sem rede).
PORTAS_SIMULADAS_ABERTAS = {22, 80, 443}

HOSTS_LOCAIS = {"localhost", "127.0.0.1", "::1"}
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$", re.IGNORECASE)

AVISO_ETICO = (
    "USO ÉTICO: esta ferramenta é educacional e defensiva. Use SOMENTE em "
    "computadores seus, laboratório local ou alvos com autorização expressa "
    "e documentada do responsável. Não verifique portas de terceiros sem "
    "permissão."
)


def validar_host(host: str) -> str:
    """Normaliza e valida um host (nome ou IP). Levanta ValueError se inválido."""
    h = host.strip().lower()
    h = re.sub(r"^[a-z][a-z0-9+.-]*://", "", h)  # aceita colar uma URL
    h = h.split("/")[0].rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]  # IPv6 entre colchetes, como em URLs
    try:
        return str(ipaddress.ip_address(h))
    except ValueError:
        pass
    if len(h) > 253 or ".." in h or not _HOST_RE.match(h):
        raise ValueError(
            f"host inválido: {host!r}. Exemplos válidos: 127.0.0.1, "
            "localhost, meu-servidor.local"
        )
    return h


def eh_localhost(host: str) -> bool:
    """True se o host é a própria máquina (permitido sem trava)."""
    if host in HOSTS_LOCAIS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def analisar_portas(especificacao: str) -> list[int]:
    """Converte '22,80,8000-8002' em lista ordenada sem duplicados.

    Levanta ValueError para valores fora de 1-65535, intervalos invertidos
    ou mais de MAX_PORTAS portas.
    """
    portas: set[int] = set()
    for parte in especificacao.split(","):
        parte = parte.strip()
        if not parte:
            continue
        if "-" in parte:
            inicio_txt, _, fim_txt = parte.partition("-")
            try:
                inicio, fim = int(inicio_txt), int(fim_txt)
            except ValueError:
                raise ValueError(f"intervalo de portas inválido: {parte!r}")
            if inicio > fim:
                raise ValueError(
                    f"intervalo invertido: {parte!r} (início maior que o fim)")
            portas.update(range(inicio, fim + 1))
        else:
            try:
                portas.add(int(parte))
            except ValueError:
                raise ValueError(f"porta inválida: {parte!r} (use números)")
        if len(portas) > MAX_PORTAS:
            raise ValueError(
                f"muitas portas: o limite é {MAX_PORTAS} por execução "
                "(ferramenta de inventário pontual, não de varredura massiva).")
    if not portas:
        raise ValueError("nenhuma porta informada.")
    invalidas = [p for p in portas if not 1 <= p <= 65535]
    if invalidas:
        raise ValueError(
            f"porta(s) fora do intervalo 1-65535: {sorted(invalidas)}")
    return sorted(portas)


def nome_servico(porta: int) -> str:
    """Nome conhecido do serviço da porta, ou 'desconhecido'."""
    if porta in PORTAS_COMUNS:
        return PORTAS_COMUNS[porta]
    try:
        return socket.getservbyport(porta, "tcp")
    except OSError:
        return "desconhecido"


def conectar_real(host: str, porta: int, timeout: float) -> str:
    """Tenta uma conexão TCP e classifica o estado da porta.

    Retorna 'aberta' (conexão aceita), 'fechada' (recusada) ou
    'filtrada/sem resposta' (timeout ou outro erro de rede).
    """
    familia = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        with socket.socket(familia, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            codigo = sock.connect_ex((host, porta))
    except (socket.timeout, TimeoutError):
        return "filtrada/sem resposta"
    except OSError:
        return "filtrada/sem resposta"
    if codigo == 0:
        return "aberta"
    if codigo == errno.ECONNREFUSED:
        return "fechada"
    return "filtrada/sem resposta"


def conectar_simulado(host: str, porta: int, timeout: float) -> str:
    """Estado fictício para o modo --simular (nenhuma rede é usada)."""
    return "aberta" if porta in PORTAS_SIMULADAS_ABERTAS else "fechada"


def verificar(host: str, portas: list[int], timeout: float = 1.0,
              conector=conectar_real) -> list[dict]:
    """Verifica cada porta e retorna a lista de resultados com recomendações."""
    resultados = []
    for porta in portas:
        estado = conector(host, porta, timeout)
        item = {"porta": porta, "servico": nome_servico(porta),
                "estado": estado}
        if estado == "aberta" and porta in RECOMENDACOES:
            item["recomendacao"] = RECOMENDACOES[porta]
        resultados.append(item)
    return resultados


def formatar(resultados: list[dict], host: str, formato: str,
             simulado: bool) -> str:
    """Formata os resultados em texto, JSON ou CSV."""
    abertas = [r for r in resultados if r["estado"] == "aberta"]
    if formato == "json":
        return json.dumps(
            {"host": host, "simulado": simulado,
             "total_verificado": len(resultados),
             "total_abertas": len(abertas), "resultados": resultados},
            ensure_ascii=False, indent=2)
    if formato == "csv":
        saida = io.StringIO()
        escritor = csv.writer(saida)
        escritor.writerow(["host", "porta", "servico", "estado"])
        for r in resultados:
            escritor.writerow([host, r["porta"], r["servico"], r["estado"]])
        return saida.getvalue().rstrip("\n")
    linhas = []
    if simulado:
        linhas.append("[SIMULAÇÃO — dados fictícios, nenhuma conexão foi feita]")
    linhas.append(f"Host: {host}")
    linhas.append(f"Portas verificadas: {len(resultados)}")
    linhas.append(f"Portas abertas: {len(abertas)}")
    for r in resultados:
        linhas.append(f"  {r['porta']}/tcp ({r['servico']}): {r['estado']}")
    if abertas:
        linhas.append("Recomendações:")
        for r in abertas:
            dica = r.get("recomendacao",
                         "confirme se este serviço precisa estar exposto; "
                         "se não precisar, feche a porta no firewall.")
            linhas.append(f"  - {r['porta']}/tcp ({r['servico']}): {dica}")
    else:
        linhas.append("Nenhuma porta aberta encontrada na lista verificada.")
    return "\n".join(linhas)


def confirmar_autorizacao(host: str) -> bool:
    """Confirmação interativa quando --autorizado não foi passada."""
    print(AVISO_ETICO, file=sys.stderr)
    try:
        resposta = input(
            f"Você confirma que é dono de {host} ou tem autorização expressa "
            "para verificar as portas dele? Digite AUTORIZADO para continuar: ")
    except EOFError:
        return False
    return resposta.strip().upper() == "AUTORIZADO"


def criar_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verificador-de-portas-abertas",
        description=(
            "Verifica quais portas TCP estão abertas em um computador seu ou "
            "autorizado (connect scan simples), com nome do serviço e "
            "recomendações defensivas. Ferramenta educacional de "
            "cibersegurança defensiva."),
        epilog=AVISO_ETICO + " Localhost é permitido direto; host externo "
                              "exige --autorizado. Para estudar sem rede, "
                              "use --simular.")
    parser.add_argument(
        "host", nargs="?", default="127.0.0.1",
        help="host a verificar (padrão: 127.0.0.1, a sua própria máquina)")
    parser.add_argument(
        "--portas", metavar="LISTA",
        help="portas separadas por vírgula, aceita intervalo "
             "(ex.: 22,80,443,8000-8010). Padrão: 20 portas comuns. "
             f"Limite de {MAX_PORTAS} portas por execução.")
    parser.add_argument(
        "--autorizado", action="store_true",
        help="confirma que você é dono do host ou tem autorização expressa "
             "(obrigatório para host externo; localhost não precisa)")
    parser.add_argument(
        "--simular", "--offline", dest="simular", action="store_true",
        help="modo offline: não usa rede, mostra um resultado fictício "
             "para demonstração/estudo")
    parser.add_argument(
        "--formato", choices=["texto", "json", "csv"], default="texto",
        help="formato da saída (padrão: texto)")
    parser.add_argument(
        "--saida", metavar="ARQUIVO",
        help="salva o resultado neste arquivo além de imprimir")
    parser.add_argument(
        "--timeout", type=float, default=1.0, metavar="SEGUNDOS",
        help="timeout de cada conexão, entre 0.1 e 10 (padrão: 1)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = criar_parser().parse_args(argv)

    try:
        host = validar_host(args.host)
        portas = (analisar_portas(args.portas) if args.portas
                  else sorted(PORTAS_COMUNS))
        if not 0.1 <= args.timeout <= 10:
            raise ValueError("timeout deve estar entre 0.1 e 10 segundos.")
    except ValueError as erro:
        print(f"Erro: {erro}", file=sys.stderr)
        return 2

    if args.simular:
        conector = conectar_simulado
    else:
        conector = conectar_real
        # Trava ética: host externo só com autorização explícita.
        if not eh_localhost(host) and not args.autorizado:
            if sys.stdin.isatty():
                if not confirmar_autorizacao(host):
                    print("Operação cancelada: autorização não confirmada.",
                          file=sys.stderr)
                    return 2
            else:
                print(
                    "Recusado: verificar portas de host externo exige a "
                    "flag --autorizado.\n" + AVISO_ETICO +
                    "\nSe você tem autorização, rode de novo com --autorizado. "
                    "Para verificar a sua própria máquina, use 127.0.0.1. "
                    "Para apenas estudar sem rede, use --simular.",
                    file=sys.stderr)
                return 2

    resultados = verificar(host, portas, args.timeout, conector)
    texto = formatar(resultados, host, args.formato, args.simular)
    print(texto)
    if args.saida:
        try:
            Path(args.saida).write_text(texto + "\n", encoding="utf-8")
        except OSError as erro:
            print(f"Erro ao salvar em {args.saida}: {erro}", file=sys.stderr)
            return 2
        print(f"Resultado salvo em {args.saida}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
