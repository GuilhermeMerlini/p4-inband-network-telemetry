#!/usr/bin/env python3
import os
import sys

from scapy.all import (
    TCP,
    FieldLenField,
    FieldListField,
    IntField,
    IPOption,
    ShortField,
    get_if_list,
    sniff,
    Ether, 
    IP
)
from scapy.layers.inet import _IPOption_HDR


def get_if():
    ifs=get_if_list()
    iface=None
    for i in get_if_list():
        if "eth0" in i:
            iface=i
            break;
    if not iface:
        print("Cannot find eth0 interface")
        exit(1)
    return iface

class IPOption_MRI(IPOption):
    name = "MRI"
    option = 31
    fields_desc = [ _IPOption_HDR,
                    FieldLenField("length", None, fmt="B",
                                  length_of="swids",
                                  adjust=lambda pkt,l:l+4),
                    ShortField("count", 0),
                    FieldListField("swids",
                                   [],
                                   IntField("", 0),
                                   length_from=lambda pkt:pkt.count*4) ]
    
def handle_pkt(pkt):
    # Verifica se é pacote INT pelo nosso EtherType (0x1212)
    if pkt.haslayer(Ether) and pkt[Ether].type == 0x1212:
        print("\n" + "="*50)
        print(">>> PACOTE COM TELEMETRIA (INT) RECEBIDO <<<")
        print("="*50)
        
        # Pega o payload cru do Ethernet (onde estão os dados INT e depois o IPv4)
        raw_data = bytes(pkt[Ether].payload)
        
        # Extrai os dados do Cabeçalho PAI (agora ocupa os primeiros 9 bytes)
        tamanho_filho = int.from_bytes(raw_data[0:4], byteorder='big')
        qtd_filhos = int.from_bytes(raw_data[4:8], byteorder='big')
        
        # O byte 8 guarda a nossa flag de MTU e o padding. 
        # Com bitshift (>> 7), isolamos exatamente o 1º bit da esquerda
        estouro_mtu = (raw_data[8] >> 7) & 0x01
        
        print(f"| CABEÇALHO PAI |")
        print(f"| Tamanho do Filho: {tamanho_filho} bits")
        print(f"| Quantidade de Saltos: {qtd_filhos}")
        
        # Exibe o alerta exigido pela especificação
        if estouro_mtu == 1:
            print(f"| [!] ALERTA DE MTU: Limite de 1500 bytes ultrapassado!")
            print(f"| A telemetria foi cortada e não representa o caminho completo.")
        else:
            print(f"| Status MTU: OK (Caminho completo registrado)")
            
        print("-" * 50)
        
        offset = 9 # Atualizamos o offset para começar a ler os Filhos a partir do byte 9
        
        # Extrai as informações de cada Switch dinamicamente
        for i in range(qtd_filhos):
            # 13 bytes por filho = 104 bits
            filho_bytes = raw_data[offset : offset+13] 
            filho_int = int.from_bytes(filho_bytes, byteorder='big')
            
            # Fazemos os bitshifts para tirar os bits exatos de cada campo
            id_switch     = (filho_int >> 72) & 0xFFFFFFFF
            porta_entrada = (filho_int >> 63) & 0x1FF
            porta_saida   = (filho_int >> 54) & 0x1FF
            timestamp     = (filho_int >> 6)  & 0xFFFFFFFFFFFF
            # padding ocupa os ultimos 6 bits, então os descartamos com o shift de 6
            
            print(f"| SALTO {i+1} | Switch ID: {id_switch}")
            print(f"| -> Porta de Entrada: {porta_entrada}")
            print(f"| -> Porta de Saída:   {porta_saida}")
            print(f"| -> Timestamp (enq):  {timestamp}")
            print("-" * 50)
            
            offset += 13
            
        # O que sobrar depois do offset é o pacote IPv4 original
        print(">>> PAYLOAD ORIGINAL DO PACOTE (IPv4) <<<")
        ipv4_pkt = IP(raw_data[offset:])
        ipv4_pkt.show()
        sys.stdout.flush()

def main():
    ifaces = [i for i in os.listdir('/sys/class/net/') if 'eth' in i]
    iface = ifaces[0]
    print("sniffing on %s" % iface)
    sys.stdout.flush()
    sniff(iface = iface,
          prn = lambda x: handle_pkt(x))

if __name__ == '__main__':
    main()
