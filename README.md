# Lab IDS com Suricata

Laboratório de detecção de intrusão numa máquina Linux só. O Suricata monitora a interface de loopback (`lo`) em modo pcap e quatro ataques reais, disparados contra a própria máquina, precisam ser detectados por 8 regras escritas para o lab.

A explicação completa, com as regras e os alertas reais, está em [`index.html`](index.html). Abra o arquivo no navegador.

## Como funciona

- **Defensor:** Suricata, capturando o tráfego de `127.0.0.1` para `127.0.0.1`.
- **Atacante:** `nmap`, `ping` e `curl`, rodando na mesma máquina.
- **Objetivo:** mostrar que um IDS detecta ataque pelo comportamento do tráfego, sem depender de antivírus ou do conteúdo de arquivos.

Tudo acontece no loopback. Nenhum pacote sai da máquina.

## Os ataques

| Ataque | Comando | Regras (SID) |
|---|---|---|
| Port scan SYN | `nmap -sS 127.0.0.1` | 9000001 |
| Scan agressivo (inclui NULL e XMAS) | `nmap -A 127.0.0.1` | 9000002, 9000004, 9000005 |
| ICMP flood | `ping -f -c 100 127.0.0.1` | 9000010 |
| HTTP suspeito (User-Agent do sqlmap e path traversal) | `curl -A "sqlmap/1.0" http://127.0.0.1:8080/` e `curl http://127.0.0.1:8080/etc/passwd` | 9000020, 9000022 |

## Duas formas de detectar

**Volume (threshold).** Para port scan e flood, a regra conta pacotes por janela de tempo. Um SYN é normal, 20 SYN em 3 segundos é varredura.

```
alert tcp any any -> any any (msg:"LAB PORT SCAN SYN scan"; flags:S; detection_filter: track by_src, count 20, seconds 3; sid:9000001;)
```

**Assinatura de conteúdo.** Para HTTP, a regra procura texto conhecido no pacote, como o User-Agent de uma ferramenta de ataque.

```
alert http any any -> any any (msg:"LAB HTTP SQLMAP user-agent"; http.user_agent; content:"sqlmap"; nocase; sid:9000020;)
```

## Resultado da execução de 25/05/2026

- 2.980 alertas no total, 2.165 deles das regras do lab
- 7 das 8 regras dispararam

A regra 9000021 (path traversal com `../`) não disparou porque o `curl` normaliza a URL antes de enviar: `/../etc/passwd` chega ao servidor como `/etc/passwd`. A regra 9000022, que procura `/etc/passwd` na URI, cobriu o caso.

Os alertas brancos de *TCPv4 invalid checksum* são normais no loopback do Linux, que não calcula checksum nessa interface por otimização.

## Onde ficam os alertas

| Arquivo | Formato | Uso |
|---|---|---|
| `/var/log/suricata/fast.log` | texto | leitura rápida |
| `/var/log/suricata/eve.json` | JSON | integração com SIEM, como Splunk ou Elastic |

## Aviso

Os comandos de ataque são para a sua própria máquina, no loopback. Rodar varredura ou flood contra sistema de terceiros sem autorização é crime.
