import json
import os
import re
import sys
from socket import AF_UNIX, SOCK_DGRAM, socket

# Exit error codes (estilo VT)
ERR_NO_REQUEST_MODULE = 1
ERR_BAD_ARGUMENTS = 2
ERR_NO_RESPONSE = 3
ERR_SOCKET_OPERATION = 4
ERR_FILE_NOT_FOUND = 5
ERR_INVALID_JSON = 6

try:
    import requests
    from requests.exceptions import Timeout
except Exception:
    print("No module 'requests' found in Wazuh framework.")
    sys.exit(ERR_NO_REQUEST_MODULE)

# Global vars
debug_enabled = False
timeout = 15
retries = 2
pwd = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))

LOG_FILE = f'{pwd}/logs/integrations.log'
SOCKET_ADDR = f'{pwd}/queue/sockets/queue'

# argv indexes (igual patrón)
ALERT_INDEX = 1
APIKEY_INDEX = 2
HOOK_INDEX = 3

def debug(msg: str) -> None:
    if debug_enabled:
        with open(LOG_FILE, 'a') as f:
            f.write(msg + '\n')

def get_json_alert(file_location: str) -> dict:
    try:
        with open(file_location) as alert_file:
            return json.load(alert_file)
    except FileNotFoundError:
        debug(f"# JSON file doesn't exist: {file_location}")
        sys.exit(ERR_FILE_NOT_FOUND)
    except json.decoder.JSONDecodeError as e:
        debug(f"# Invalid JSON: {e}")
        sys.exit(ERR_INVALID_JSON)

def send_msg(msg: dict, agent: dict = None) -> None:
    """
    Formato EXACTO del script de VirusTotal para preservar agente.
    """
    if not agent or agent.get('id') == '000':
        string = '1:kaspersky_opentip_inline:{0}'.format(json.dumps(msg))
    else:
        location = '[{0}] ({1}) {2}'.format(
            agent.get('id', '000'),
            agent.get('name', 'unknown'),
            agent.get('ip', 'any')
        )
        location = location.replace('|', '||').replace(':', '|:')
        string = '1:{0}->kaspersky_opentip_inline:{1}'.format(location, json.dumps(msg))

    try:
        sock = socket(AF_UNIX, SOCK_DGRAM)
        sock.connect(SOCKET_ADDR)
        sock.send(string.encode())
        sock.close()
    except FileNotFoundError:
        debug(f'# Error: Unable to open socket connection at {SOCKET_ADDR}')
        sys.exit(ERR_SOCKET_OPERATION)

def opentip_query(sha256: str, apikey: str, hook_url: str) -> dict:
    # hook_url esperado: https://opentip.kaspersky.com/api/v1/search/hash?request=
    url = f"{hook_url}{sha256}"
    headers = {"x-api-key": apikey}
    for attempt in range(retries + 1):
        try:
            r = requests.get(url, headers=headers, timeout=timeout)
            if r.status_code == 200:
                return r.json()
            # si no es 200, devolvemos algo usable para lab
            return {"Zone": "Error", "FileGeneralInfo": {"FileStatus": f"HTTP_{r.status_code}"}}
        except Timeout:
            debug(f"# Timeout. Remaining retries: {retries - attempt}")
            continue
        except Exception as e:
            debug(str(e))
            return {"Zone": "Error", "FileGeneralInfo": {"FileStatus": "RequestFailed"}}

    return {"Zone": "Error", "FileGeneralInfo": {"FileStatus": "Timeout"}}

def process_args(args):
    if len(args) < 4:
        debug("# Error: Wrong arguments")
        sys.exit(ERR_BAD_ARGUMENTS)

    alert_file = args[ALERT_INDEX]
    apikey = args[APIKEY_INDEX]
    hook_url = args[HOOK_INDEX]

    alert = get_json_alert(alert_file)

    # Solo syscheck
    if 'syscheck' not in alert:
        return

    # Solo cuando se añade un archivo (LAB)
    if alert['syscheck'].get('event') != 'added':
        return

    # Necesitamos sha256
    sha256 = alert['syscheck'].get('sha256_after', '')
    if not isinstance(sha256, str) or len(re.findall(r'\b[a-fA-F0-9]{64}\b', sha256)) != 1:
        return

    path = alert['syscheck'].get('path', '')
    agent = alert.get('agent', {})

    # Consulta OpenTIP
    ot = opentip_query(sha256, apikey, hook_url)

    zone = ot.get("Zone", "Unknown")
    status = (ot.get("FileGeneralInfo", {}) or {}).get("FileStatus", "Unknown")

    # Mensaje final (igual patrón VT)
    out = {
        "integration": "kaspersky_opentip_inline",
        "kaspersky": {
            "zone": zone,
            "status": status,
            "hash_type": "sha256",
            "hash": sha256,
            "original_filepath": path
        },
        "source": {
            "alert_id": alert.get("id", ""),
            "file": path,
            "sha256": sha256,
            "sha1": alert['syscheck'].get("sha1_after", ""),
            "md5": alert['syscheck'].get("md5_after", "")
        }
    }

    send_msg(out, agent)

def main(args):
    global debug_enabled
    # debug opcional: si añades "debug" al final de la llamada
    debug_enabled = len(args) > 4 and args[4] == 'debug'
    process_args(args)

if __name__ == '__main__':
    main(sys.argv)
