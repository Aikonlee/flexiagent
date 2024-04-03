import binascii
import random
import socket
import os
import errno
import sys
import fwutils
import traceback
globals = os.path.join(os.path.dirname(os.path.realpath(__file__)) , '..' , '..')
sys.path.append(globals)


import fwglobals
import struct 

__version__ = '1.0.0'

g_stun_log = None # log object
g_stun_socket = None
g_stun_teardown = False
g_stun_sessions = {}

list_sock_tunnels = {} 

STUN_SERVERS = (
    'stun.l.google.com:19302',
    'stun1.l.google.com:19302',
    'stun2.l.google.com:19302',
    'stun3.l.google.com:19302',
    'stun4.l.google.com:19302',
    'stun.ekiga.net:3478',
    'stun.cheapvoip.com:3478',
    'stun.gmx.de:3478',
    'stun.gmx.net:3478',
    'stun.stunprotocol.org:3478',
)

STUN_SERVERS_SHORT_LIST = (   # Used for quick start of fwagent daemon
    'stun.l.google.com:19302',
    'stun.gmx.de:3478',
    'stun.stunprotocol.org:3478',
)

stun_servers_list = STUN_SERVERS
MagicCookie = '2112a442'

DEFAULTS = {
    'stun_port': 3478,
    'source_ip': '0.0.0.0',
    'source_port': 54320
}

# stun attributes
MappedAddress = '0001'
ResponseAddress = '0002'
ChangeRequest = '0003'
SourceAddress = '0004'
ChangedAddress = '0005'
Username = '0006'
Password = '0007'
MessageIntegrity = '0008'
ErrorCode = '0009'
UnknownAttribute = '000A'
ReflectedFrom = '000B'
XorOnly = '0021'
XorMappedAddress = '0020'
ServerName = '8022'
SecondaryAddress = '8050'  # Non standard extension

# types for a stun message
BindRequestMsg = '0001'
BindResponseMsg = '0101'
BindErrorResponseMsg = '0111'
SharedSecretRequestMsg = '0002'
SharedSecretResponseMsg = '0102'
SharedSecretErrorResponseMsg = '0112'

# type for a vxLAN message
vxLanMsg = '08000000'

dictAttrToVal = {'MappedAddress': MappedAddress,
                 'ResponseAddress': ResponseAddress,
                 'ChangeRequest': ChangeRequest,
                 'SourceAddress': SourceAddress,
                 'ChangedAddress': ChangedAddress,
                 'Username': Username,
                 'Password': Password,
                 'MessageIntegrity': MessageIntegrity,
                 'ErrorCode': ErrorCode,
                 'UnknownAttribute': UnknownAttribute,
                 'ReflectedFrom': ReflectedFrom,
                 'XorOnly': XorOnly,
                 'XorMappedAddress': XorMappedAddress,
                 'ServerName': ServerName,
                 'SecondaryAddress': SecondaryAddress}

dictMsgTypeToVal = {
    'BindRequestMsg': BindRequestMsg,
    'BindResponseMsg': BindResponseMsg,
    'BindErrorResponseMsg': BindErrorResponseMsg,
    'SharedSecretRequestMsg': SharedSecretRequestMsg,
    'SharedSecretResponseMsg': SharedSecretResponseMsg,
    'SharedSecretErrorResponseMsg': SharedSecretErrorResponseMsg}

dictValToMsgType = {}

dictValToAttr = {}

Blocked = "Blocked"
OpenInternet = "Open Internet"
FullCone = "Full Cone"
SymmetricUDPFirewall = "Symmetric UDP Firewall"
RestricNAT = "Restricted NAT"
RestricPortNAT = "Restricted Port NAT"
SymmetricNAT = "Symmetric NAT"

def b2a_hexstr(abytes):
    return binascii.b2a_hex(abytes).decode("ascii")

def xor_convert(abytes, xor_str):
    bytes_len = len(abytes)
    if (bytes_len != len(xor_str)/2 or len(xor_str)%2 !=0):
        stun_log("Stun: missmatch xor_convert. %s, %s" % (str(abytes), xor_str))
        return abytes
    xor_bytes = binascii.a2b_hex(xor_str)
    res = bytearray(bytes_len)
    for i in range(bytes_len):
        res[i] = abytes[i] ^ xor_bytes[i]
    return res

def _initialize():
    global dictValToAttr, dictValToMsgType
    global list_sock_tunnels
    dictValToAttr= {v: k for k, v in list(dictAttrToVal.items())}
    dictValToMsgType = {v: k for k, v in list(dictMsgTypeToVal.items())}

def finalize():
    global g_stun_socket, g_stun_teardown
    global list_sock_tunnels
    stun_log(f"Stun: teardown")
    g_stun_teardown = True
    if g_stun_socket:
        stun_log(f"Stun: kill g_stun_socket={g_stun_socket})")
        g_stun_socket.close()   # Break waiting in s.recvfrom() for response from dead server
        g_stun_socket = None
    if list_sock_tunnels:
        for item in list(list_sock_tunnels.items()):
            sock = item[1]["socket"]
            stun_log(f"Stun: kill list_sock_tunnels={sock})")
            sock.close()   # Break waiting in s.recvfrom() for response from dead server
        list_sock_tunnels = None

def set_log(log):
    global g_stun_log
    g_stun_log = log

def gen_tran_id():
    a = ''.join(random.choice('0123456789ABCDEF') for i in range(24))
    # return binascii.a2b_hex(a)
    return a
    

def encode_attr(type: int, value: bytes) -> bytes:
    value = bytes(value)
    data = struct.pack('!HH', type, len(value)) + value
    if (r := len(data) % 4) != 0:
        data += b'\x00' * (4 - r)
    return data


def parse_stun_request(buf = ''):
    retVal = {'Resp': False, 'ExternalIP': None, 'ExternalPort': None,
              'SourceIP': None, 'SourcePort': None, 'ChangedIP': None,
              'ChangedPort': None,'Req': False}
    if buf:
        if msgtype in dictValToMsgType:
            if dictValToMsgType[msgtype] != "BindRequestMsg" :
                stun_log(f"Stun: msg is not  BindRequestMsg !!!")
                return
        len_message = int(b2a_hexstr(buf[2:4]), 16)
        len_remain = len_message
        base = 20
        
        stun_log(f"Stun: parse BindRequestMsg : len_remain = {len_remain}")
        while len_remain:
            attr_type = b2a_hexstr(buf[base:(base + 2)])
            stun_log(f"Stun: parse BindRequestMsg : attr_len = {attr_len}   > len_remain {len_remain}")
            attr_len = int(b2a_hexstr(buf[(base + 2):(base + 4)]), 16)
            
            stun_log(f"Stun: parse BindRequestMsg : attr_len = {attr_len}   > len_remain {len_remain}")
            # add protection for buffer boundaries
            if attr_len > len_remain and attr_len <= 12:
                retVal['Resp'] = False
                retVal['Req'] = True
                return retVal
            if attr_type == ChangeRequest:
                stun_log(f"Stun: parse BindRequestMsg    ChangeRequest")
            if attr_type == ResponseAddress:
                port = int(b2a_hexstr(buf[base + 6:base + 8]), 16)
                ip = ".".join([
                    str(int(b2a_hexstr(buf[base + 8:base + 9]), 16)),
                    str(int(b2a_hexstr(buf[base + 9:base + 10]), 16)),
                    str(int(b2a_hexstr(buf[base + 10:base + 11]), 16)),
                    str(int(b2a_hexstr(buf[base + 11:base + 12]), 16))
                ])
                
                stun_log(f"Stun: BindRequestMsg  parse  ResponseAddress: {ip}:{port} got remote public ip and port ")
                retVal['ExternalIP'] = ip
                retVal['ExternalPort'] = port
            if attr_type == MappedAddress:
                
                stun_log(f"Stun: BindRequestMsg  parse      MappedAddress")
                port = int(b2a_hexstr(buf[base + 6:base + 8]), 16)
                ip = ".".join([
                    str(int(b2a_hexstr(buf[base + 8:base + 9]), 16)),
                    str(int(b2a_hexstr(buf[base + 9:base + 10]), 16)),
                    str(int(b2a_hexstr(buf[base + 10:base + 11]), 16)),
                    str(int(b2a_hexstr(buf[base + 11:base + 12]), 16))
                ])
                retVal['ExternalIP'] = ip
                retVal['ExternalPort'] = port

            base = base + 4 + attr_len
            len_remain = len_remain - (4 + attr_len)
    
    stun_log(f"Stun: ++++ BindRequestMsg  parse  retVal {retVal}")
    return retVal

def stun_request_data(send_data="", dev_id=None):
    pub_ip = None
    pub_port = None
    nat_type = None
    
    if send_data == "":
        pubIp = None
        pubPort = None
        if dev_id:
            #interface['public_ip'], interface['public_port'], interface['nat_type'] = \
            pub_ip, pub_port, nat_type = fwglobals.g.stun_wrapper.find_addr(dev_id)
        if pub_ip is None or pub_ip =='':
            pubIp = binascii.hexlify(socket.inet_aton('172.20.0.153'))  # ac140099
            pubIp = b2a_hexstr(socket.inet_aton('172.20.0.153'))
            pubPort = '%x' % (5000) # 0x1388
            
            stun_log(f"Stun: {dev_id}  not have public ip and port!  ")
            return ''
        else:
            stun_log(f"Stun: {pub_ip}    {socket.inet_aton(pub_ip)}  {binascii.hexlify(socket.inet_aton(pub_ip))}   =======")
            pubIp = binascii.hexlify(socket.inet_aton(pub_ip))
            pubIp = b2a_hexstr(socket.inet_aton(pub_ip))
            #pubIp = socket.inet_aton(pub_ip)
            stun_log(f"Stun: {dev_id}   {pub_ip}:{pub_port} {nat_type}  ")
            pubPort = '%x' % (pub_port) 
            
        ##stun_log(f"Stun: Do stun_request_data  {encode_attr(ChangeRequest, '00000006')}  ")
        
        changeRequest = ''.join([ChangeRequest, '0004', "00000006"])
        stun_log(f"Stun: CREATE stun_request_data with  {pubPort} {pubIp}  ({pub_ip}:{pub_port} )" )
        
        """
        ##stun_log(f"Stun: Do stun_request_data  try {encode_attr(ResponseAddress, b'' + b'' % pub_port + socket.inet_aton(pub_ip))}  ")
        ResponseAddressValue = ''.join(['0001' , pubPort, pubIp])
        stun_log(f"Stun: Do stun_request_data   ResponseAddressValue [{ResponseAddressValue}]")
        responseAddressRequest = ''.join([ResponseAddress, '0008', ResponseAddressValue])
        RequestPayload = changeRequest + responseAddressRequest
        """
        RequestPayload = changeRequest 
        stun_log(f"Stun: Do stun_request_data   RequestPayload [{RequestPayload}]")
        send_data = RequestPayload

    str_len = "%#04d" % (len(send_data) / 2)
    trans_id = MagicCookie + gen_tran_id()
    str_data = ''.join([BindRequestMsg, str_len, trans_id, send_data])
    data = binascii.a2b_hex(str_data.strip())
    #stun_log("Stun: stun_request_data: %s" %(data))
    stun_log("Stun: stun_request_data: %s" %(str_data))
    ##stun_log("Stun:  PARSE our request  : ")
    ##test = parse_stun_request(data)
    ##stun_log("Stun:  PARSE our request  END ")
    return   data #str_data
        
def stun_req_handle(session_data = None):
    """
    session_data : {'Req': True, 'trans_id': trans_id, 'ServerIp': host, 'ServerPort': port, 'ClientIp':source_ip, 'ClientPort':source_port
                    'Resp': False, 'ExternalIP': None, 'ExternalPort': None,
                    'SourceIP': None, 'SourcePort': None, 'ChangedIP': None,
                    'ChangedPort': None}
    """
    if session_data == None:
        return
    
def stun_test(sock, host, port, source_ip, source_port, send_data=""):
    retVal = {'Resp': False, 'ExternalIP': None, 'ExternalPort': None,
              'SourceIP': None, 'SourcePort': None, 'ChangedIP': None,
              'ChangedPort': None}
    str_len = "%#04d" % (len(send_data) / 2)
    trans_id = MagicCookie + gen_tran_id()
    str_data = ''.join([BindRequestMsg, str_len, trans_id, send_data])
    data = binascii.a2b_hex(str_data)
    stun_session = {'Req': True, 'reqTime': time.time(),'trans_id': trans_id, 'ServerIp': host, 'ServerPort': port, 'ClientIp':source_ip, 'ClientPort':source_port, 
                    'Resp': False, 'ExternalIP': None, 'ExternalPort': None,
                    'SourceIP': None, 'SourcePort': None, 'ChangedIP': None,
                    'ChangedPort': None}
    global g_stun_sessions
    
    for _ in range (2):
        stun_log(f"Stun: send from  {source_ip}:{source_port}")
        stun_log("Stun: sendto: %s:%s" %(str(host), str(port)))
        try:
            sock.sendto(data, (host, port))
        except Exception as e:
            stun_log(f"Stun: sendto {host}:{port}: {str(e)}", 'warning')
            retVal['Resp'] = False
            return retVal
        
        g_stun_sessions.update({f"{source_ip}:{source_port}": stun_session})  
        stun_log(f"Stun: send from  {source_ip}:{source_port} REQUEST ret {stun_session}")
        ##self.thread_stun_session = fwthread.FwThread(target=self.stun_session_thread_func, name='stun_session', log=self.log)
        return stun_session

import fwstun_wrapper

def wait_on_stun_resp(src_ip, src_port):
    time_remain = 6
    stun_session = g_stun_sessions.get(f"{src_ip}:{src_port}")
    
    stun_log(f"Tunnel/STUN:  SHOW g_stun_sessions: {g_stun_sessions}")
    if not stun_session:
        retVal['Resp'] = False
        return retVal    
    while (stun_session['Req'] == True): 
        retVal = stun_session
        if stun_session['Resp'] == True: 
            stun_session['Req'] = False # we get the response so clear the flag Req
            return retVal
        
        time_remain -= 1
        stun_log(f"Tunnel/STUN:   time_remain : {time_remain}")
        stun_log(f"Tunnel/STUN:   STUN msg : diff time  {time.time() - stun_session['reqTime'] }. ");
                    
        if time_remain == 0:
            # remove the stun session data
            stun_session['Req'] = False 
            stun_log(f"Tunnel/STUN: should  rm item  stun_session: {stun_session}")
            #g_stun_sessions.pop(f"{src_ip}:{src_port}")
            #stun_log(f"Tunnel/STUN:  rm item and show g_stun_sessions: {g_stun_sessions}")
            return retVal
        time.sleep(1)
        stun_session = g_stun_sessions.get(f"{src_ip}:{src_port}")
        
    return stun_session     

    
def get_nat_type(s, source_ip, source_port, stun_host, stun_port, idx_start):
    _initialize()
    port = stun_port
    stun_log("Stun: Do Test1")
    resp = False
    found_idx = 0
    stun_data = ''

    if stun_host:
        ret = stun_test(s, stun_host, port, source_ip, source_port, stun_data)
        
        stun_log("Stun: Do Test1:  ***  ======       wait_on_stun_resp       ===== ")
        wait_on_stun_resp(source_ip, source_port)
        resp = ret['Resp']
    else:
        list_len = len(stun_servers_list)
        for idx in range(idx_start, idx_start+list_len):

            global g_stun_teardown
            if g_stun_teardown:
                stun_log(f"Stun: get_nat_type: break loop on teardown")
                return None, None, None

            stun_host_ = stun_servers_list[idx%list_len]
            #FLEXIWAN_FIX: handle STUN server addresses in the form of ip:port
            stun_info = stun_host_.split(':')
            stun_host_ = stun_info[0]
            if len (stun_info) == 2:
                port = int(stun_info[1])
            else:
                port = 3789
            stun_log('Stun: Trying STUN host: %s' %(stun_host_))
            ret = stun_test(s, stun_host_, port, source_ip, source_port)
            
            stun_log("Stun: Do Test1:    ======       wait_on_stun_resp       ===== ")
            wait_on_stun_resp(source_ip, source_port)
            resp = ret['Resp']
            if resp:
                found_idx = idx
                stun_host = stun_host_
                break

    if not resp:
        return Blocked, ret, ''
    stun_log("Stun: Result: %s" %(ret))
    exIP = ret['ExternalIP']
    exPort = ret['ExternalPort']
    changedIP = ret['ChangedIP']
    changedPort = ret['ChangedPort']
    if ret['ExternalIP'] == source_ip:
        changeRequest = ''.join([ChangeRequest, '0004', "00000006"])
        ret = stun_test(s, stun_host, port, source_ip, source_port,
                        changeRequest)
        
        stun_log("Stun: Do Test:    ======       wait_on_stun_resp       ===== ")
        wait_on_stun_resp(source_ip, source_port)
        if ret['Resp']:
            typ = OpenInternet
        else:
            typ = SymmetricUDPFirewall
    else:
        changeRequest = ''.join([ChangeRequest, '0004', "00000006"])
        stun_log("Stun: Do Test2")
        ret = stun_test(s, stun_host, port, source_ip, source_port,
                        changeRequest)
        stun_log("Stun: Do Test2:    ======       wait_on_stun_resp       ===== ")
        wait_on_stun_resp(source_ip, source_port)
        stun_log("Stun: Result: %s" %(ret))
        if ret['Resp']:
            typ = FullCone
        else:
            stun_log("Stun: Do Test1")
            ret = stun_test(s, changedIP, changedPort, source_ip, source_port)
            
            stun_log("Stun: Do Test1:    ======       wait_on_stun_resp       ===== ")
            wait_on_stun_resp(source_ip, source_port)
            stun_log("Stun: Result: %s" %(ret))
            if not ret['Resp']:
                return Blocked, ret, ''
            else:
                if exIP == ret['ExternalIP'] and exPort == ret['ExternalPort']:
                    changePortRequest = ''.join([ChangeRequest, '0004',
                                                "00000002"])
                    stun_log("Stun: Do Test3")
                    ret = stun_test(s, changedIP, port, source_ip, source_port,
                                    changePortRequest)
                    
                    stun_log("Stun: Do Test3:    ======       wait_on_stun_resp       ===== ")
                    wait_on_stun_resp(source_ip, source_port)
                    stun_log("Stun: Result: %s" %(ret))
                    if ret['Resp']:
                        typ = RestricNAT
                    else:
                        typ = RestricPortNAT
                else:
                    typ = SymmetricNAT
    # restore previously learned exIP and exPort in case of `RestricPortNat`
    if ret['ExternalIP'] is None and exIP is not None:
        ret['ExternalIP'] = exIP
    if ret['ExternalPort'] is None and exPort is not None:
        ret['ExternalPort'] = exPort
    return typ, ret, found_idx


def get_ip_info(source_ip="0.0.0.0", source_port=4789, stun_host=None,
                stun_port=3478, dev_name = None, idx = 0):
    """
    This function is the outside API to the stun client module.
    It retrieves the STUN type, the public IP as seen from the STUN on the other side of the
    NAT, and the public port.
    : param source_ip   : the local source IP on behalf NAT request is sent
    : param source_port : the local source port on behalf NAT request is sent
    : param stun_host   : the stun server host name or IP address
    : param stun_port   : the stun server port
    : param dev_name    : device name to bind() to
    : param idx         : index in list of STUN servers, pointing to the server to send STUN from

    """
    global g_stun_socket
    
    try:
        
        stun_log("get_ip_info: create/get sock for %s:%s" %(source_ip, source_port))
        s = get_sockets_by_addr(source_ip, source_port, dev_name)
        g_stun_socket = s
    except Exception as e:
        stun_log("get_ip_info: bind: %s" % str(e))
        g_stun_socket = None
        return ('', '', '', '')
    
    nat_type, nat, stun_idx = get_nat_type(s, source_ip, source_port, \
                                stun_host=stun_host, stun_port=stun_port, idx_start = idx)
    ##nat_type1, nat1, stun_idx1 = get_nat_type(s, source_ip, source_port, \
    ##                            stun_host='92.253.236.193', stun_port=5920, idx_start = idx)
    ##stun_log("get_ip_info: bind and send to 92.253.236.193")
    if not nat:
        return '', '', '', ''
    external_ip = nat['ExternalIP'] if nat['ExternalIP'] != None else ''
    external_port = nat['ExternalPort'] if nat['ExternalPort'] != None else ''
    nat_type = '' if nat_type == None else nat_type
    return (nat_type, external_ip, external_port, stun_idx)

def stun_log(string, level = 'debug'):
    """ Log string to log file
    : param string : string to print into the log
    : param level  : severity as a string (e.g. 'debug')
    """
    if not g_stun_log:
        return
    func = getattr(g_stun_log, level)
    if func:
        func(string)

def tunnel_pkt_parse(buf, address, port, tunnels, dev_name = None ):
    msgtype = b2a_hexstr(buf[0:4])
    if msgtype == vxLanMsg:
        #buf, (address, port) = sock.recvfrom(2048)
        vni = int(b2a_hexstr(buf[4:7]), 16)
        if not tunnels.get(vni):
            tunnels[vni] = {"dst" : address, "dstPort" : port, "dev_name": dev_name}
        else:
            stun_log("Tunnel: tunnel_pkt_parse: OLD data : vni : %s  with %s " %(vni, tunnels[vni]))
            tunnels[vni].update({"dst" : address, "dstPort" : port, "dev_name": dev_name})
            stun_log("Tunnel: tunnel_pkt_parse: UPDATE vni : %s  with %s " %(vni, tunnels[vni]))
            
        stun_log("Tunnel: tunnel_pkt_parse: msgtype: %s get " %(str(msgtype)))
        stun_log("Tunnel: tunnel_pkt_parse: msgtype: %s vni: %s" %(str(msgtype), str(vni)))
        stun_log("+++ Tunnel: msgtype: %s vni: %s:  [buf   [%s]]" %( str(msgtype), str(vni), b2a_hexstr(buf)))
        fwglobals.g.stun_wrapper.probe_tunnels_dev_new = tunnels
        stun_log("++++ Tunnel: .g.stun_wrapper.probe_tunnels_dev_new: %s" %(fwglobals.g.stun_wrapper.probe_tunnels_dev_new))
        stun_log("Tunnel: tunnels: %s" %(tunnels))
        fwglobals.g.stun_wrapper._probe_symmetric_nat()

    return tunnels


def get_sockets_by_addr(source_ip="0.0.0.0", source_port=4789, dev_name = None):
    
    global list_sock_tunnels
    if not list_sock_tunnels.get(f"{source_ip}:{source_port}"):

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(5)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            stun_log("Sock: binding to %s:%d" %(source_ip, source_port))
            if dev_name != None:
                sock.setsockopt(socket.SOL_SOCKET, 25, dev_name.encode())
            sock.bind((source_ip, source_port))
        except Exception as e:
            stun_log("Sock: bind: %s" % str(e))
            sock.close()
            return list_sock_tunnels
        stun_log(f"Sock:         **************            opened socket  for {source_ip}:{source_port} ")
        list_sock_tunnels[f"{source_ip}:{source_port}"] = {"source_ip" : source_ip, "source_port" : source_port, "socket" : sock, "dev_name": dev_name}

    ##stun_log("Sock: Exist list_sock_tunnels: %s" %(list_sock_tunnels))
    ##stun_log(f"Sock: opened socket {source_ip}:{source_port} : {list_sock_tunnels[f'{source_ip}:{source_port}']['socket']} ")
    return list_sock_tunnels[f"{source_ip}:{source_port}"]["socket"]
    #read_from_sockets(dev_name)
    
def stun_pkt_parse(buf = None, trans_id = None):
    
    retVal = {'Resp': False, 'ExternalIP': None, 'ExternalPort': None,
              'SourceIP': None, 'SourcePort': None, 'ChangedIP': None,
              'ChangedPort': None}
    if buf:
        msgtype = b2a_hexstr(buf[0:2])
        try:
            if msgtype in dictValToMsgType:
                if dictValToMsgType[msgtype] == "BindRequestMsg" :
                    stun_log("++++ STUN:  received BindRequestMsg message from %s :  [buf   [%s]]" %( addr, b2a_hexstr(buf)))
                    
                    parse_stun_request(buf)
                    retVal['Resp'] = True
                    return retVal
        except KeyError:
            stun_log("STUN: received unknown message type: %s" %(msgtype), 'warning')
            retVal['Resp'] = False
            return retVal
        except Exception as e:
            stun_log(f"STUN: An error occurred: {str(e)}", 'warning')
            retVal['Resp'] = False
            return retVal
        
        try:
            # from some reason we sometimes get msgtype u'00800' resulting KeyError exception
            bind_resp_msg = dictValToMsgType[msgtype] == "BindResponseMsg"
        except KeyError:
            stun_log("++++ STUN: *** UNKNOWN message received:  [buf   [%s]]" %( b2a_hexstr(buf)))
            msgtype2 = b2a_hexstr(buf[0:4])
            stun_log(f"STUN: msgtype2 : {msgtype2}   {vxLanMsg}")
            if msgtype2 == vxLanMsg: 
                stun_log("====/STUN: msg_type2: %s" %(str(msgtype2)))
                #stun_log("Tunnel/STUN: msgtype: %s vni: %s" %(str(msgtype), str(vni)))
                tunnels_data = {}
                dev_name = fwutils.get_interface_name(source_ip)
                tunnel_pkt_parse(buf, addr[0], addr[1], tunnels_data, dev_name)
            stun_log("STUN: received unknown message type: %s" %(msgtype), 'warning')
            retVal['Resp'] = False
            return retVal
        except Exception as e:
            stun_log(f"STUN: An error occurred: {str(e)}", 'warning')
            retVal['Resp'] = False
            return retVal
        trans_id_match = trans_id.upper() == b2a_hexstr(buf[4:20]).upper()
        stun_log(f"STUN: trans_id in pkt  {b2a_hexstr(buf[4:20]).upper()}   {trans_id.upper() }")
        if not bind_resp_msg or not trans_id_match:
            retVal['Resp'] = False
            return retVal

        len_message = int(b2a_hexstr(buf[2:4]), 16)
        len_remain = len_message
        base = 20
        while len_remain:
            attr_type = b2a_hexstr(buf[base:(base + 2)])
            attr_len = int(b2a_hexstr(buf[(base + 2):(base + 4)]), 16)
            # add protection for buffer boundaries
            if attr_len > len_remain and attr_len <= 12:
                retVal['Resp'] = True
                return retVal
            if attr_type == MappedAddress:
                port = int(b2a_hexstr(buf[base + 6:base + 8]), 16)
                ip = ".".join([
                    str(int(b2a_hexstr(buf[base + 8:base + 9]), 16)),
                    str(int(b2a_hexstr(buf[base + 9:base + 10]), 16)),
                    str(int(b2a_hexstr(buf[base + 10:base + 11]), 16)),
                    str(int(b2a_hexstr(buf[base + 11:base + 12]), 16))
                ])
                retVal['ExternalIP'] = ip
                retVal['ExternalPort'] = port
            if attr_type == XorMappedAddress:
                port = int(b2a_hexstr(xor_convert(buf[base + 6:base + 8], MagicCookie[0:4])), 16)
                ip = ".".join([
                    str(int(b2a_hexstr(xor_convert(buf[base + 8:base + 9], MagicCookie[0:2])), 16)),
                    str(int(b2a_hexstr(xor_convert(buf[base + 9:base + 10], MagicCookie[2:4])), 16)),
                    str(int(b2a_hexstr(xor_convert(buf[base + 10:base + 11], MagicCookie[4:6])), 16)),
                    str(int(b2a_hexstr(xor_convert(buf[base + 11:base + 12], MagicCookie[6:8])), 16))
                ])
                retVal['ExternalIP'] = ip
                retVal['ExternalPort'] = port
            if attr_type == SourceAddress:
                port = int(b2a_hexstr(buf[base + 6:base + 8]), 16)
                ip = ".".join([
                    str(int(b2a_hexstr(buf[base + 8:base + 9]), 16)),
                    str(int(b2a_hexstr(buf[base + 9:base + 10]), 16)),
                    str(int(b2a_hexstr(buf[base + 10:base + 11]), 16)),
                    str(int(b2a_hexstr(buf[base + 11:base + 12]), 16))
                ])
                retVal['SourceIP'] = ip
                retVal['SourcePort'] = port
            if attr_type == ChangedAddress:
                port = int(b2a_hexstr(buf[base + 6:base + 8]), 16)
                ip = ".".join([
                    str(int(b2a_hexstr(buf[base + 8:base + 9]), 16)),
                    str(int(b2a_hexstr(buf[base + 9:base + 10]), 16)),
                    str(int(b2a_hexstr(buf[base + 10:base + 11]), 16)),
                    str(int(b2a_hexstr(buf[base + 11:base + 12]), 16))
                ])
                retVal['ChangedIP'] = ip
                retVal['ChangedPort'] = port

            base = base + 4 + attr_len
            len_remain = len_remain - (4 + attr_len)
        retVal['Resp'] = True
        
        stun_log(f"STUN: RETURN : {trans_id}   {retVal}")
        return retVal

    return retVal

import time
def read_from_sockets(dev_name = None):
    tunnels_data = {} 
    stun_log(f"read_from_sockets!!")
    #stun_log(f"read_from_sockets:     {list_sock_tunnels}")
    for item in list(list_sock_tunnels.items()):
        stun_log(f"Tunnel/STUN:  item: {item}")
        stun_log("Tunnel/STUN:  item source_ip: %s" %(item[1]["source_ip"]))
        pkts_to_read = 10
        sock = item[1]["socket"]
        src_ip = item[1]["source_ip"]
        src_port = item[1]["source_port"]
        #if dev_name is None:
        dev_name = fwutils.get_interface_name(src_ip)
        for _ in range(pkts_to_read):
          
          try:
            #buf, (address, port) = sock.recvfrom(2048)
            
            stun_log("Tunnel/STUN: listen : %s:%s on %s" %(str(src_ip), str(src_port), dev_name )) 
            buff, (address, port) = sock.recvfrom(2048)
                
            stun_log("Tunnel/STUN: recvfrom: %s:%s" %(str(address), str(port)))            
          except socket.timeout as e:
            stun_log("Tunnel/STUN: There are no packets: %s" %(str(e)), 'warning')
            break
          except Exception as e:
            stun_log("Tunnel/STUN: recvfrom: %s" %(str(e)), 'warning')
            continue
        # handle packet 
        
          msgtype = b2a_hexstr(buff[0:4])
          if msgtype == vxLanMsg:
            if len(buff) < 8:
                continue
            stun_log("Tunnel/STUN: msgtype: %s" %(str(msgtype)))
            
            tunnel_pkt_parse(buff, address, port, tunnels_data, dev_name)
          else:
            _initialize()
            msg_type = b2a_hexstr(buff[0:2])
            stun_log(f"Tunnel/STUN: msgtype: {msgtype} socket.getdefaulttimeout() {socket.getdefaulttimeout()}")
            if msg_type in dictValToMsgType:
                stun_log("Tunnel: msgtype: %s is STUN!!! " %(str(msgtype)))
                stun_session = g_stun_sessions.get(f"{src_ip}:{src_port}")
                if not stun_session:
                    return
                    
                stun_log(f"Tunnel: STUN msg : reqTime {stun_session['reqTime'] }  now {time.time()}   ::: trans_id is {stun_session['trans_id']} ")
                _trans_id = stun_session['trans_id']
                if _trans_id.upper() == b2a_hexstr(buff[4:20]).upper():
                    ret = stun_pkt_parse(buf = buff, trans_id = stun_session['trans_id'])
                    if ret['Resp']:
                        
                        stun_log(f"Tunnel: STUN msg :  before update :  {g_stun_sessions[f'{src_ip}:{src_port}']}")
                        g_stun_sessions[f"{src_ip}:{src_port}"].update(ret)
                        """
                        g_stun_sessions[f"{src_ip}:{src_port}"].update(
                            'Resp': ret['Resp'], 'ExternalIP': ret['ExternalIP'], 'ExternalPort': ret['ExternalPort'],
                            'SourceIP': ret['SourceIP'], 'SourcePort': ret['SourcePort'], 'ChangedIP': ret['ChangedIP'],
                            'ChangedPort': ret['ChangedPort']
                        )"""
                        stun_log(f"Tunnel: STUN msg :  response :  {g_stun_sessions[f'{src_ip}:{src_port}']}")
                    
                else:
                    # looks the response packet with data was lost.
                    stun_log(f"Tunnel: STUN msg : diff time  {time.time() - stun_session['reqTime'] }. Skip the response ??? ");
                    
                
            # from some reason we sometimes get msgtype u'00800' resulting KeyError exception
                #bind_resp_msg = dictValToMsgType[msgtype]


def get_remote_ip_info(source_ip="0.0.0.0", source_port=4789, dev_name = None):
    """
    This function is the outside API to the symmetric nat traversal.
    It retrieves the remote IP and PORT as seen from incoming packets from the other side of the tunnel.
    : param source_ip   : the local source IP on behalf NAT request is sent
    : param source_port : the local source port on behalf NAT request is sent
    : param dev_name    : device name to bind() to

    """
    tunnels = {}
    pkts_to_read = 10
    
    # list_sock_tunnels[f"{source_ip}:{source_port}"] = {"source_ip" : source_ip, "source_port" : source_port, "socket" : sock} 
    stun_log("Tunnel:  list_sock_tunnels: %s" %(list_sock_tunnels))
    get_sockets_by_addr(source_ip, source_port, dev_name)

    return tunnels

