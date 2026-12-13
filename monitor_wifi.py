#!/usr/bin/env python3
"""
Monitor de Wi-Fi — alerta aparelho novo na SUA rede.

Uso defensivo, na sua própria rede: lê a tabela ARP do sistema
(Linux: /proc/net/arp; Windows/macOS: comando `arp -a`), compara
com a lista de aparelhos conhecidos que VOCÊ cadastrou e avisa
quando aparece um MAC que não estava lá.

Ele não invade, não derruba e não espiona ninguém: só lê a lista
que o seu próprio computador já conhece da rede local.
"""
import json
import os
import re
import subprocess
import sys
from datetime import datetime

MAC_RE = re.compile(r"\b([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\b")
IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
ARQUIVO_CONHECIDOS = "aparelhos_conhecidos.json"
ARQUIVO_HISTORICO = "historico_alertas.jsonl"


def normalizar_mac(mac):
    """'AA-BB-CC-DD-EE-FF' -> 'aa:bb:cc:dd:ee:ff'. Inválido -> None."""
    if not isinstance(mac, str):
        return None
    m = MAC_RE.fullmatch(mac.strip())
    if not m:
        return None
    return mac.strip().lower().replace("-", ":")


def ip_valido(ip):
    if not isinstance(ip, str) or not IP_RE.fullmatch(ip.strip()):
        return False
    return all(0 <= int(p) <= 255 for p in ip.strip().split("."))


def mac_aleatorio(mac):
    """MAC 'localmente administrado' (bit 1 do 1º byte) = costuma ser
    MAC aleatório de celular, que muda a cada conexão."""
    norm = normalizar_mac(mac)
    if norm is None:
        return False
    return bool(int(norm.split(":")[0], 16) & 0x02)


def analisar_texto_arp(texto):
    """Extrai [{ip, mac}] de qualquer formato de `arp -a` / /proc/net/arp.
    Linhas sem MAC válido, broadcast e MAC zerado são ignoradas."""
    aparelhos = []
    vistos = set()
    for linha in (texto or "").splitlines():
        macs = MAC_RE.findall(linha)
        ips = [ip for ip in IP_RE.findall(linha) if ip_valido(ip)]
        if not macs or not ips:
            continue
        mac = normalizar_mac(macs[0])
        if mac in (None, "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            continue
        chave = (ips[0], mac)
        if chave in vistos:
            continue
        vistos.add(chave)
        aparelhos.append({"ip": ips[0], "mac": mac})
    return aparelhos


def ler_rede_local():
    """Lê a tabela ARP do próprio sistema. Sem rede/root: lista vazia."""
    try:
        with open("/proc/net/arp", encoding="utf-8") as f:
            return analisar_texto_arp(f.read())
    except OSError:
        pass
    try:
        saida = subprocess.run(["arp", "-a"], capture_output=True,
                               text=True, timeout=10)
        return analisar_texto_arp(saida.stdout)
    except (OSError, subprocess.SubprocessError):
        return []


def comparar(atuais, conhecidos):
    """conhecidos: {mac: nome}. Retorna (novos, conhecidos_vistos, sumidos)."""
    conhecidos_norm = {}
    for mac, nome in (conhecidos or {}).items():
        norm = normalizar_mac(mac)
        if norm:
            conhecidos_norm[norm] = nome
    novos, vistos = [], []
    macs_atuais = set()
    for ap in atuais or []:
        mac = normalizar_mac(ap.get("mac", ""))
        if not mac or not ip_valido(ap.get("ip", "")):
            continue
        macs_atuais.add(mac)
        item = {"ip": ap["ip"], "mac": mac,
                "mac_aleatorio": mac_aleatorio(mac)}
        if mac in conhecidos_norm:
            item["nome"] = conhecidos_norm[mac]
            vistos.append(item)
        else:
            novos.append(item)
    sumidos = [{"mac": m, "nome": n} for m, n in conhecidos_norm.items()
               if m not in macs_atuais]
    return novos, vistos, sumidos


def montar_alerta(novos, quando=None):
    quando = quando or datetime.now().strftime("%d/%m/%Y %H:%M")
    if not novos:
        return f"✅ {quando} — nenhum aparelho novo na sua rede."
    linhas = [f"🚨 {quando} — {len(novos)} aparelho(s) NOVO(s) na sua rede:"]
    for ap in novos:
        extra = " (MAC aleatório, típico de celular)" if ap.get("mac_aleatorio") else ""
        linhas.append(f"  • IP {ap['ip']}  MAC {ap['mac']}{extra}")
    linhas.append("Se não for seu, troque a senha do Wi-Fi e reinicie o roteador.")
    return "\n".join(linhas)


def carregar_conhecidos(caminho=ARQUIVO_CONHECIDOS):
    try:
        with open(caminho, encoding="utf-8") as f:
            dados = json.load(f)
        return dados if isinstance(dados, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def salvar_conhecidos(conhecidos, caminho=ARQUIVO_CONHECIDOS):
    tmp = caminho + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(conhecidos, f, ensure_ascii=False, indent=2)
    os.replace(tmp, caminho)  # troca atômica: nunca deixa arquivo pela metade


def registrar_historico(novos, caminho=ARQUIVO_HISTORICO, quando=None):
    if not novos:
        return 0
    quando = quando or datetime.now().isoformat(timespec="seconds")
    with open(caminho, "a", encoding="utf-8") as f:
        for ap in novos:
            f.write(json.dumps({"quando": quando, **ap},
                               ensure_ascii=False) + "\n")
    return len(novos)


def main(argv):
    if "--teste" in argv:
        import testar_100
        return testar_100.main()
    conhecidos = carregar_conhecidos()
    atuais = ler_rede_local()
    if "--cadastrar" in argv:
        # Primeira vez: tudo que está na rede agora vira "conhecido".
        for ap in atuais:
            conhecidos.setdefault(ap["mac"], "meu aparelho")
        salvar_conhecidos(conhecidos)
        print(f"✅ {len(conhecidos)} aparelho(s) cadastrado(s) como conhecidos.")
        print("Edite aparelhos_conhecidos.json pra dar nome a cada um.")
        return 0
    novos, vistos, _ = comparar(atuais, conhecidos)
    print(montar_alerta(novos))
    print(f"Conhecidos na rede agora: {len(vistos)} | total visto: {len(atuais)}")
    registrar_historico(novos)
    return 1 if novos else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

# --- Reforco robusto: lista negra de IPs sem permissao ---
class ListaNegra:
    def __init__(self): self.bloqueados={}
    def bloquear(self,ip,motivo="sem permissao"):
        self.bloqueados[ip]=motivo; return f"BLOQUEADO {ip}: {motivo}"
    def esta_bloqueado(self,ip): return ip in self.bloqueados
