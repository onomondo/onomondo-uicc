#!/bin/sh
# Attach srsUE to srsEPC over a ZeroMQ radio link, with softsim as the USIM (PC/SC through vpcd).
# Run as root: srsran_attach.sh <softsim> <srsRAN 4G source dir, built in build/>
set -eu
softsim=$(realpath "$1")
srsran=$(realpath "$2")
files=$(realpath "$(dirname "$0")/../files")

cd "$(mktemp -d)"
cp -R "$files" files
for f in srsepc/epc srsenb/enb srsenb/sib srsenb/rr srsenb/rb srsue/ue; do
	cp "$srsran/$f.conf.example" "${f#*/}.conf"
done

# The subscriber srsEPC knows is the card: EF.IMSI (TS 31.102 4.2.2) and K, OPc from the key file
imsi=$(sed 's/^..//;s/\(.\)\(.\)/\2\1/g;s/^.//' files/3f00/7ff0/6f07)
k=$(cut -c1-32 files/3f00/a001)
opc=$(cut -c33-64 files/3f00/a001)
echo "ue,mil,$imsi,$k,opc,$opc,8000,000000000000,7,dynamic" > user_db.csv

pids=
trap 'rc=$?; kill $pids 2>/dev/null || :; wait; [ $rc = 0 ] || tail -n 40 ./*.log' EXIT
run() { # run <name> <command...>: in the background, output to <name>.log
	name=$1
	shift
	"$@" > "$name.log" 2>&1 &
	pids="$pids $!"
}
await() { # await <seconds> <condition>
	timeout "$1" sh -c "until $2; do sleep 0.1; done"
}

# pcscd loads vpcd, which listens for the card; systemd starts pcscd on demand, in a container nothing does
[ -S /run/pcscd/pcscd.comm ] || pcscd --disable-polkit
timeout 10 pcsc_scan -r
export UBSAN_OPTIONS=halt_on_error=1
run softsim "$softsim"
card=$!
await 10 'pcsc_scan -c | grep -q "Card inserted"'

run epc "$srsran/build/srsepc/src/srsepc" epc.conf --log.filename=stdout
run enb "$srsran/build/srsenb/src/srsenb" enb.conf --log.filename=stdout --rf.device_name=zmq \
	--rf.device_args="tx_port=tcp://*:2000,rx_port=tcp://localhost:2001"
run ue "$srsran/build/srsue/src/srsue" ue.conf --log.filename=stdout --rf.device_name=zmq \
	--rf.device_args="tx_port=tcp://*:2001,rx_port=tcp://localhost:2000" --usim.mode=pcsc
await 180 'grep -q "Network attach successful" ue.log'

# softsim exits on SIGUSR1, non-zero if a sanitizer has a finding
kill -USR1 "$card"
wait "$card"
echo "srsran_attach: OK"
