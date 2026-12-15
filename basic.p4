/* -*- P4_16 -*- */
#include <core.p4>
#include <v1model.p4>

const bit<16> TYPE_IPV4 = 0x800;
const bit<16> TYPE_INT  = 0x1212; // EtherType customizado para o pacote INT

/*************************************************************************
*********************** H E A D E R S  ***********************************
*************************************************************************/

typedef bit<9>  egressSpec_t;
typedef bit<48> macAddr_t;
typedef bit<32> ip4Addr_t;

header ethernet_t {
    macAddr_t dstAddr;
    macAddr_t srcAddr;
    bit<16>   etherType;
}

header ipv4_t {
    bit<4>    version;
    bit<4>    ihl;
    bit<8>    diffserv;
    bit<16>   totalLen;
    bit<16>   identification;
    bit<3>    flags;
    bit<13>   fragOffset;
    bit<8>    ttl;
    bit<8>    protocol;
    bit<16>   hdrChecksum;
    ip4Addr_t srcAddr;
    ip4Addr_t dstAddr;
}

// Cabeçalhos INT conforme especificação
header int_pai_t {
    bit<32> tamanho_filho;
    bit<32> quantidade_filhos;
    bit<1>  estouro_mtu; // Requisito Bônus 1: flag de MTU
    bit<7>  padding_pai; // Preenchimento para ser múltiplo de 8 (72 bits totais)
}

header int_filho_t {
    bit<32> id_switch;
    bit<9>  porta_entrada;
    bit<9>  porta_saida;
    bit<48> timestamp;
    bit<6>  padding; // O tamanho em bits deve ser múltiplo de 8 (fecha 104 bits)
}

struct metadata {
    bit<32> count;         // Para o parser saber quantos filhos ler
    bit<8>  current_index; // Guarda qual índice o switch atual preencheu
    bit<1>  int_adicionado; // 1 se este switch inseriu um filho neste pacote
}

struct headers {
    ethernet_t       ethernet;
    int_pai_t        int_pai;
    int_filho_t[10]  int_filhos; // Suporta até 10 saltos
    ipv4_t           ipv4;
}

/*************************************************************************
*********************** P A R S E R  ***********************************
*************************************************************************/

// O Parser precisa iterar sobre a quantidade de filhos informada no pai
parser MyParser(packet_in packet,
                out headers hdr,
                inout metadata meta,
                inout standard_metadata_t standard_metadata) {

    state start {
        transition parse_ethernet;
    }

    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            TYPE_IPV4: parse_ipv4;
            TYPE_INT:  parse_int_pai; // Redireciona pacotes que já tem INT
            default: accept;
        }
    }

    state parse_int_pai {
        packet.extract(hdr.int_pai);
        meta.count = hdr.int_pai.quantidade_filhos;
        transition select(meta.count) {
            0: parse_ipv4;
            default: parse_int_filho;
        }
    }

    state parse_int_filho {
        packet.extract(hdr.int_filhos.next);
        meta.count = meta.count - 1;
        transition select(meta.count) {
            0: parse_ipv4;
            default: parse_int_filho;
        }
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        transition accept;
    }
}

/*************************************************************************
************   C H E C K S U M    V E R I F I C A T I O N   *************
*************************************************************************/

control MyVerifyChecksum(inout headers hdr, inout metadata meta) {
    apply {  }
}


/*************************************************************************
**************  I N G R E S S   P R O C E S S I N G   *******************
*************************************************************************/

control MyIngress(inout headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t standard_metadata) {
    
    action drop() {
        mark_to_drop(standard_metadata);
    }

    action ipv4_forward(macAddr_t dstAddr, egressSpec_t port) {
        standard_metadata.egress_spec = port;
        hdr.ethernet.srcAddr = hdr.ethernet.dstAddr;
        hdr.ethernet.dstAddr = dstAddr;
        hdr.ipv4.ttl = hdr.ipv4.ttl - 1;
    }

    table ipv4_lpm {
        key = { hdr.ipv4.dstAddr: lpm; }
        actions = { ipv4_forward; drop; NoAction; }
        size = 1024;
        default_action = drop();
    }

    // Ação para configurar o ID do switch via plano de controle
    action add_int_data(bit<32> sw_id) {
        bit<32> tamanho_adicional = 13; // Tamanho padrão para ser adicionado (1 filho = 104 bits, considera que já tem o cabeçalho pai)

        if (!hdr.int_pai.isValid()) {
            hdr.int_pai.setValid();
            hdr.int_pai.tamanho_filho = 104;
            hdr.int_pai.quantidade_filhos = 0;
            hdr.int_pai.estouro_mtu = 0; 
            hdr.ethernet.etherType = TYPE_INT; 
            tamanho_adicional = 22; // Não tinha o cabeçalho pai então agora o tamanho é 9 bytes do Pai + 13 bytes do Filho
        }

        // Checagem do estouro do MTU
        if (standard_metadata.packet_length + tamanho_adicional <= 1500) {
            
            // A quantidade de filhos vira o índice
            bit<32> idx = hdr.int_pai.quantidade_filhos;
            
            // Impede estouro do array caso passe de 10 switches
            if (idx < 10) {
                hdr.int_filhos[idx].setValid();
                hdr.int_filhos[idx].id_switch = sw_id;
                hdr.int_filhos[idx].porta_entrada = standard_metadata.ingress_port;
                
                // Salva o índice exato para o Egress usar depois
                meta.current_index = (bit<8>)idx;
                meta.int_adicionado = 1;
                
                hdr.int_pai.quantidade_filhos = idx + 1;
            }
        } else {
            hdr.int_pai.estouro_mtu = 1;
        }
    }

    table int_setup {
        actions = { add_int_data; NoAction; }
        default_action = NoAction();
    }
    

    apply {
        if (hdr.ipv4.isValid()) {
            ipv4_lpm.apply();
            int_setup.apply(); // Aplica a tabela que injeta o ID do switch
        }
    }
}

/*************************************************************************
****************  E G R E S S   P R O C E S S I N G   *******************
*************************************************************************/

control MyEgress(inout headers hdr,
                 inout metadata meta,
                 inout standard_metadata_t standard_metadata) {
    apply {
        // Só completa o filho se este switch realmente inseriu um no Ingress.
        // Sem essa checagem, em caso de estouro de MTU ou de mais de 10 saltos,
        // current_index ficaria 0 e o primeiro salto seria sobrescrito.
        if (hdr.int_pai.isValid() && meta.int_adicionado == 1) {
            
            // Recupera o índice que o Ingress gravou
            bit<8> idx = meta.current_index;
            
            if (idx < 10) {
                hdr.int_filhos[idx].porta_saida = standard_metadata.egress_port;
                hdr.int_filhos[idx].timestamp = (bit<48>)standard_metadata.enq_timestamp;
            }
        }
    }
}

/*************************************************************************
*************   C H E C K S U M    C O M P U T A T I O N   **************
*************************************************************************/

control MyComputeChecksum(inout headers  hdr, inout metadata meta) {
     apply {
        update_checksum(
        hdr.ipv4.isValid(),
            { hdr.ipv4.version,
              hdr.ipv4.ihl,
              hdr.ipv4.diffserv,
              hdr.ipv4.totalLen,
              hdr.ipv4.identification,
              hdr.ipv4.flags,
              hdr.ipv4.fragOffset,
              hdr.ipv4.ttl,
              hdr.ipv4.protocol,
              hdr.ipv4.srcAddr,
              hdr.ipv4.dstAddr },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16);
    }
}

/*************************************************************************
***********************  D E P A R S E R  *******************************
*************************************************************************/

control MyDeparser(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.int_pai);    // Só vai emitir se for válido
        packet.emit(hdr.int_filhos); // Só vai emitir os índices válidos
        packet.emit(hdr.ipv4);
    }
}

/*************************************************************************
***********************  S W I T C H  *******************************
*************************************************************************/

V1Switch(
MyParser(),
MyVerifyChecksum(),
MyIngress(),
MyEgress(),
MyComputeChecksum(),
MyDeparser()
) main;
