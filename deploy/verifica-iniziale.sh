#!/bin/sh
# verifica-iniziale.sh - verifiche e download dei dati prima del primo avvio di dyna_cyber_agent.
# Va eseguito da root. Ogni comando gira come utente del servizio (gli stessi permessi dell'agente) e non scrive
# nulla sulle macchine monitorate. Prosegue anche se un passo fallisce e alla fine riepiloga.
#   uso: verifica-iniziale.sh [file-di-configurazione]
CONF=${1:-/etc/dyna_cyber_agent/agent.yaml}
USER_SVC=dyna_cyber_agent

[ "$(id -u)" = 0 ] || { echo "eseguire come root" >&2; exit 1; }
[ -r "$CONF" ] || { echo "configurazione non trovata: $CONF" >&2; exit 1; }

FALLITI=
for opt in --check --llm-ping --send-test-mail --geo-update --geo-status --intel-update --intel-status --vuln-sync --vuln-status; do
  echo
  echo "==> $opt"
  if ! su -s /bin/sh "$USER_SVC" -c "dyna_cyber_agent --config '$CONF' $opt"; then
    FALLITI="$FALLITI $opt"
  fi
done

echo
if [ -z "$FALLITI" ]; then
  echo "Tutto ok. Puoi avviare: service dyna_cyber_agent start"
else
  echo "Passi falliti:$FALLITI"
  exit 1
fi
