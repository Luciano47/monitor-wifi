#!/usr/bin/env python3
"""Prova 100/100 do Monitor de Wi-Fi (sem tocar na rede de verdade)."""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from monitor_wifi import (analisar_texto_arp, carregar_conhecidos, comparar,
                          ip_valido, mac_aleatorio, montar_alerta,
                          normalizar_mac, registrar_historico,
                          salvar_conhecidos)

checks = []


def ok(nome, cond):
    checks.append((nome, bool(cond)))


# 1) Normalização de MAC (20)
for i in range(20):
    mac = f"AA-BB-CC-DD-EE-{i:02X}"
    ok(f"normaliza {mac}", normalizar_mac(mac) == f"aa:bb:cc:dd:ee:{i:02x}")
# 2) MAC inválido é recusado (15)
for lixo in ["", "zz:zz:zz:zz:zz:zz", "aa:bb:cc", "aa:bb:cc:dd:ee:ff:00",
             None, 123, "aabbccddeeff", "aa.bb.cc.dd.ee.ff", "gg:11:22:33:44:55",
             "aa:bb:cc:dd:ee", "  ", "aa--bb--cc--dd--ee--ff", "1:2:3:4:5:6",
             "aa:bb:cc:dd:ee:fg", "MAC"]:
    ok(f"recusa MAC {lixo!r}", normalizar_mac(lixo) is None)
# 3) IP válido/inválido (15)
for i in range(8):
    ok(f"IP ok 192.168.0.{i}", ip_valido(f"192.168.0.{i}"))
for lixo in ["999.1.1.1", "1.2.3", "1.2.3.4.5", "a.b.c.d", "", None, "256.0.0.1"]:
    ok(f"recusa IP {lixo!r}", not ip_valido(lixo))
# 4) Leitura de tabela ARP Linux e Windows (15)
linux = "\n".join(
    ["IP address HW type Flags HW address Mask Device"] +
    [f"192.168.0.{10+i} 0x1 0x2 aa:bb:cc:dd:ee:{i:02x} * wlan0"
     for i in range(10)] +
    ["192.168.0.99 0x1 0x0 00:00:00:00:00:00 * wlan0",
     "linha sem nada"])
aps = analisar_texto_arp(linux)
ok("ARP linux lê 10", len(aps) == 10)
ok("ARP linux ignora MAC zerado", all(a["mac"] != "00:00:00:00:00:00" for a in aps))
windows = "\n".join(
    [f"  192.168.1.{20+i}        aa-bb-cc-dd-ee-{i:02x}     dinâmico"
     for i in range(5)] +
    ["  192.168.1.255        ff-ff-ff-ff-ff-ff     estático"])
aps_w = analisar_texto_arp(windows)
ok("ARP windows lê 5", len(aps_w) == 5)
ok("ARP windows ignora broadcast", all(a["mac"] != "ff:ff:ff:ff:ff:ff" for a in aps_w))
ok("ARP windows normaliza hífen", aps_w[0]["mac"] == "aa:bb:cc:dd:ee:00")
ok("ARP vazio", analisar_texto_arp("") == [])
ok("ARP None", analisar_texto_arp(None) == [])
ok("ARP duplicado conta 1",
   len(analisar_texto_arp(linux + "\n" + linux.splitlines()[1])) == 10)
for i in range(7):
    ok(f"ARP ip confere {i}", aps[i]["ip"] == f"192.168.0.{10+i}")
# 5) Comparação: novo x conhecido x sumido (20)
conhecidos = {f"aa:bb:cc:dd:ee:{i:02x}": f"aparelho {i}" for i in range(5)}
atuais = ([{"ip": f"192.168.0.{10+i}", "mac": f"aa:bb:cc:dd:ee:{i:02x}"}
           for i in range(5)] +
          [{"ip": "192.168.0.77", "mac": "de:ad:be:ef:00:01"}])
novos, vistos, sumidos = comparar(atuais, conhecidos)
ok("detecta 1 novo", len(novos) == 1 and novos[0]["mac"] == "de:ad:be:ef:00:01")
ok("5 conhecidos vistos", len(vistos) == 5)
ok("nenhum sumido", sumidos == [])
ok("nome do conhecido vem junto", vistos[0]["nome"] == "aparelho 0")
novos2, _, sumidos2 = comparar(atuais[:3], conhecidos)
ok("sem novo quando só conhecidos", novos2 == [])
ok("2 sumidos detectados", len(sumidos2) == 3 - 1)
ok("lista vazia sem erro", comparar([], {}) == ([], [], []))
ok("lixo na lista é ignorado",
   comparar([{"ip": "x", "mac": "y"}, {"ip": "1.1.1.1"}], {}) == ([], [], []))
for i in range(12):
    n, v, _ = comparar([{"ip": "10.0.0.9", "mac": f"11:22:33:44:55:{i:02x}"}],
                       {f"11:22:33:44:55:{i:02x}": "meu"})
    ok(f"conhecido {i} não alerta", n == [] and len(v) == 1)
# 6) MAC aleatório de celular (5)
ok("MAC aleatório detectado", mac_aleatorio("02:11:22:33:44:55"))
ok("MAC aleatório 06", mac_aleatorio("06:11:22:33:44:55"))
ok("MAC de fábrica não é aleatório", not mac_aleatorio("00:11:22:33:44:55"))
ok("MAC inválido não é aleatório", not mac_aleatorio("lixo"))
ok("MAC aleatório maiúsculo", mac_aleatorio("0A:11:22:33:44:55"))
# 7) Alerta + arquivos (10)
alerta = montar_alerta(novos, quando="12/12/2026 23:20")
ok("alerta tem o IP novo", "192.168.0.77" in alerta)
ok("alerta tem o MAC novo", "de:ad:be:ef:00:01" in alerta)
ok("alerta orienta trocar senha", "troque a senha do Wi-Fi" in alerta)
ok("sem novo = tudo certo", "nenhum aparelho novo" in montar_alerta([]))
with tempfile.TemporaryDirectory() as tmp:
    arq = os.path.join(tmp, "conhecidos.json")
    salvar_conhecidos(conhecidos, arq)
    ok("salva e carrega conhecidos", carregar_conhecidos(arq) == conhecidos)
    ok("arquivo inexistente = {}", carregar_conhecidos(arq + ".nada") == {})
    with open(arq, "w") as f:
        f.write("{quebrado")
    ok("arquivo quebrado = {} sem travar", carregar_conhecidos(arq) == {})
    hist = os.path.join(tmp, "hist.jsonl")
    ok("histórico grava o novo", registrar_historico(novos, hist) == 1)
    ok("histórico sem novo grava 0", registrar_historico([], hist) == 0)
    with open(hist, encoding="utf-8") as f:
        registro = json.loads(f.readline())
    ok("histórico tem MAC e hora",
       registro["mac"] == "de:ad:be:ef:00:01" and "quando" in registro)


def main():
    falhas = [n for n, passou in checks if not passou]
    for n in falhas:
        print("FALHOU -", n)
    print(f"OK - {sum(p for _, p in checks)}/{len(checks)} verificacoes aprovadas")
    return 0 if not falhas and len(checks) == 100 else 1


if __name__ == "__main__":
    sys.exit(main())
