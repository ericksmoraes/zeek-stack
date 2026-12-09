# Zeek → Graylog

O serviço `zeek-graylog` lê os logs JSON do Zeek em tempo real e envia cada registro ao Graylog no formato **GELF**. Cada campo do Zeek chega como um campo próprio no Graylog, sem precisar de extratores.

## 1. No Graylog: criar o input

1. **System → Inputs**.
2. Em *Select input*, escolha **GELF TCP** e clique em **Launch new input**.
3. Preencha:
   - **Global**: marcado (ou o nó do Graylog que vai receber);
   - **Title**: `Zeek`;
   - **Bind address**: `0.0.0.0`;
   - **Port**: `12201`;
   - TLS: deixe desligado, a menos que vá usar `--tls` no instalador.
4. **Save**. O input deve aparecer como *Running*.

Libere no firewall a porta `12201/tcp` **do IP do sensor (`ndr`) para o Graylog**.

> Prefira TCP. Com UDP, mensagens se perdem sem aviso se a rede ou o Graylog ficarem sobrecarregados.

## 2. No sensor: instalar o envio

```bash
cd /tmp/zeek-stack
bash install-graylog.sh --servidor IP_DO_GRAYLOG
```

O instalador envia uma mensagem de teste. No Graylog, busque por `"Teste da Zeek Console"` nos últimos 5 minutos.

Opções:
- `--com-conn`: envia também o `conn.log` (todas as conexões). É o log mais volumoso; confira o espaço de índice do Graylog antes de ligar.
- `--protocolo udp`, `--porta`, `--tls`.

A configuração fica em `/etc/zeek-graylog.conf`; depois de alterar, rode `systemctl restart zeek-graylog`. Para acompanhar: `journalctl -u zeek-graylog -f`. A cada minuto ele mostra quantas mensagens enviou e quantas estão na fila.

## 3. Campos no Graylog

Os nomes dos campos do Zeek viram campos do Graylog, com `.` trocado por `_`:

| Campo no Graylog | Significado |
|---|---|
| `zeek_log` | de qual log veio: `notice`, `dns`, `http`, `ssl`, `conn`… |
| `level` | nível syslog: **2** crítica, **3** alta, **4** média, **6** informativo |
| `severidade`, `categoria`, `note`, `msg` | nos alertas (`notice`) |
| `id_orig_h`, `id_orig_p`, `id_resp_h`, `id_resp_p` | origem e destino |
| `uid` | identificador da conexão; liga registros de logs diferentes |
| `query`, `host`, `uri`, `server_name`, `mime_type`, `sha256`… | campos de cada protocolo |

`source` é o nome do sensor.

### Buscas úteis

```
zeek_log:notice AND level:<=3                          # alertas críticos e altos
zeek_log:notice AND categoria:varredura-externa        # varreduras vindas da internet
zeek_log:notice AND note:"Alertas::Scanner_Externo_Conectou"
zeek_log:intel                                          # IPs/domínios de listas de ameaças
zeek_log:dns AND query:*.duckdns.org
zeek_log:http AND id_orig_h:10.100.16.30
uid:CYxyz123abc                                         # tudo de uma conexão, em todos os logs
```

## 4. Stream e alertas no Graylog

**Stream para os alertas**
1. **Streams → Create stream**, com o nome `Zeek - Alertas`.
2. **Manage rules → Add stream rule**: campo `zeek_log`, tipo *match exactly*, valor `notice`.
3. **Start stream**.

**Notificação para críticos e altos** (e-mail, Teams, Slack, webhook)
1. **Alerts → Event Definitions → Create event definition**.
2. **Condition type**: *Filter & Aggregation*.
   - **Search query**: `level:<=3`;
   - **Streams**: `Zeek - Alertas`;
   - **Search within the last** `1 minute`, **execute every** `1 minute`;
   - **Create events if**: *Filter has results*.
3. **Fields**: acrescente `msg`, `severidade`, `id_orig_h` e `id_resp_h` para eles aparecerem na mensagem da notificação.
4. **Notifications**: escolha ou crie a notificação (e-mail, HTTP, Slack, Microsoft Teams).

## Problemas comuns

| Sintoma | O que verificar |
|---|---|
| A mensagem de teste não chega | Input *Running* no Graylog? Firewall liberando 12201 do sensor? `nc -vz IP_DO_GRAYLOG 12201` no sensor. |
| `journalctl` mostra "sem conexão com o Graylog" | Mesmo de cima. O serviço tenta de novo sozinho e guarda as mensagens em memória (até 200 mil). |
| `na_fila` sempre crescendo | O Graylog não está dando conta. Veja *System → Nodes* (journal e buffers) ou tire o `conn` da lista de logs. |
| Campos aparecem como texto no Graylog e não dá para fazer `>` / `<` | Normal na primeira carga de um índice. O Graylog define o tipo pelo primeiro valor visto; no próximo índice (rotação) fica certo. |
