# LAB-VULN-OT-BAGGAGE

Lab Hacking OT BAGGAGE

Passo a passo para rodar no Kali. Tem dois caminhos — escolha A (Docker) ou B (Python direto). Antes, os passos comuns.

1. Levar os arquivos pro Kali
Copie os arquivos que estão na sua pasta de saída (os com prefixo pasta__arquivo) para uma pasta no Kali, por exemplo ~/lab:
mkdir -p ~/lab && cd ~/lab
# Copie aqui todos os arquivos (plc__*, hmi__*, analysis__*, docker-compose.yml, etc.)

2. Reconstruir a árvore de pastas

Cole isto dentro de ~/lab (mesmos comandos do README):
mkdir -p ot-baggage-lab/plc ot-baggage-lab/hmi/templates ot-baggage-lab/analysis
mv plc__plc_server.py        ot-baggage-lab/plc/plc_server.py
mv plc__requirements.txt     ot-baggage-lab/plc/requirements.txt
mv plc__Dockerfile           ot-baggage-lab/plc/Dockerfile
mv hmi__app.py               ot-baggage-lab/hmi/app.py
mv hmi__requirements.txt     ot-baggage-lab/hmi/requirements.txt
mv hmi__Dockerfile           ot-baggage-lab/hmi/Dockerfile
mv hmi__templates__login.html      ot-baggage-lab/hmi/templates/login.html
mv hmi__templates__dashboard.html  ot-baggage-lab/hmi/templates/dashboard.html
mv hmi__templates__logs.html       ot-baggage-lab/hmi/templates/logs.html
mv analysis__recon.py        ot-baggage-lab/analysis/recon.py
mv analysis__ot_exploits.py  ot-baggage-lab/analysis/ot_exploits.py
mv docker-compose.yml VULNERABILITIES.md README.md ot-baggage-lab/
cd ot-baggage-lab

Caminho A — Docker (recomendado, mais isolado)
# Instala Docker se não tiver
sudo apt update && sudo apt install -y docker.io docker-compose-plugin
sudo systemctl enable --now docker

# Sobe o lab (PLC + HMI)
sudo docker compose up --build

Pronto: HMI em http://localhost:8080 (login operador / operador), PLC em localhost:5020. Para parar: Ctrl+C e sudo docker compose down.

Caminho B — Python direto (sem Docker)
O Kali é Debian "externally-managed", então use um venv (mais limpo que --break-system-packages):
sudo apt install -y python3-venv
python3 -m venv ~/lab/venv
source ~/lab/venv/bin/activate
pip install pymodbus==3.6.9 Flask==3.0.3

Abra dois terminais (ative o venv em ambos com source ~/lab/venv/bin/activate):

# Terminal 1 — PLC
cd ~/lab/ot-baggage-lab/plc
python plc_server.py

# Terminal 2 — HMI
cd ~/lab/ot-baggage-lab/hmi
PLC_HOST=127.0.0.1 PLC_PORT=5020 python app.py

HMI: http://localhost:8080.

3. Validar e testar (terceiro terminal, venv ativo)
# checagem rápida de sintaxe
python3 -m py_compile ot-baggage-lab/plc/plc_server.py \
  ot-baggage-lab/hmi/app.py ot-baggage-lab/analysis/*.py && echo OK

cd ~/lab/ot-baggage-lab/analysis
python recon.py                      # lê o PLC sem autenticação
python ot_exploits.py recon
python ot_exploits.py scanner-bypass # veja a HMI mudar para BYPASS
python ot_exploits.py reset          # volta ao estado seguro



