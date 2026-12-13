# Monitor de Wi-Fi 📶

Alerta quando um aparelho **novo** aparece na sua rede Wi-Fi.

Ele lê a tabela ARP do seu próprio computador (Linux:
`/proc/net/arp`; Windows/macOS: `arp -a`), compara com os
aparelhos que você cadastrou como seus e avisa se surgir um
MAC desconhecido — com IP, MAC e hora, gravados em
`historico_alertas.jsonl`. Também reconhece MAC aleatório,
típico de celular.

Uso defensivo, na sua própria rede: não invade, não derruba
e não espiona ninguém. Se aparecer aparelho que não é seu,
troque a senha do Wi-Fi e reinicie o roteador.

## Como rodar (Python 3, sem instalar nada)

```bash
# 1ª vez: cadastra os aparelhos que estão na rede agora como seus
python3 monitor_wifi.py --cadastrar

# depois, quando quiser conferir se entrou alguém novo
python3 monitor_wifi.py
```

Código de saída `1` = aparelho novo encontrado (dá pra usar
em agendamento/cron); `0` = tudo conhecido.

## Teste que prova que funciona

```bash
python3 testar_100.py
# OK - 100/100 verificacoes aprovadas
```

## 🎓 Aberto para estudantes e universidades

Use em aula, trabalhos e pesquisas — licença MIT, só manter
o crédito. Issues e pull requests são bem-vindos.
