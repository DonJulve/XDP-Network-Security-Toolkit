# XDP Network Security Toolkit

Este repositorio contiene utilidades basadas en XDP (eBPF) diseñadas para operar a la velocidad de la tarjeta de red (line-rate) antes de que el tráfico alcance la pila del kernel de Linux. El proyecto consta de tres herramientas principales enfocadas en la experimentación y defensa de redes.

## Funcionalidad

### 1. ICMP Echo Request Handler (`echo_server.c`)
- **Respondedor de Pings ultrarrápido**: Intercepta paquetes ICMP (IPv4) e ICMPv6 (IPv6) de tipo *Echo Request*.
- **Procesamiento de bajo nivel**: Intercambia direcciones MAC e IP, modifica el tipo a *Echo Reply* y recalcula las sumas de verificación (checksum) de forma segura.
- **Inmunidad a Ping Floods**: Al responder mediante `XDP_TX` directamente desde el driver, protege al sistema operativo subyacente de la saturación de recursos por avalanchas ICMP.

### 2. Ghost Network Honeypot (`ghost_honeypot.c`)
- **Simulación de subredes (Deception)**: Al cargarse en una máquina (ej. una Raspberry Pi), intercepta peticiones ARP y responde con una MAC predefinida simulando la existencia de **cualquier IP** solicitada en la red.
- **Engaño activo**: Absorbe y responde automáticamente a los pings dirigidos a todas esas IPs "fantasma", engañando a escáneres de red como Nmap.
- **Protecciones integradas**: Cuenta con filtros de seguridad en el código fuente para evitar suplantar la puerta de enlace (Gateway) de la red local.

### 3. TCP SYN Tarpit (`tarpit.c`)
- **Defensa contra escáneres de puertos**: Intercepta paquetes TCP con el flag SYN (típicos de escaneos como `nmap -sS`) dirigidos a cualquier puerto de la máquina.
- **Respuesta engañosa**: Forja al vuelo un paquete de respuesta `SYN-ACK` y lo devuelve al atacante (`XDP_TX`), haciéndole creer que el puerto está abierto y a la escucha.
- **Agujero negro**: Convierte un servidor ordinario en una trampa que aparenta tener los 65.535 puertos abiertos, inutilizando los escaneos de los atacantes y ralentizando enormemente sus herramientas.

## ¿Cómo funciona?

1. **XDP (eXpress Data Path)**: Ambos programas se ejecutan en un hook de eBPF situado en el controlador del dispositivo de red, permitiendo manipular o descartar tráfico sin involucrar al sistema operativo.
2. **Evasión de monitorización**: Dado que los paquetes son devueltos a la red antes de pasar por la capa `AF_PACKET`, las herramientas tradicionales como `tcpdump` o `Wireshark` ejecutándose en la propia máquina son "ciegas" frente a este tráfico.

## Requisitos y Dependencias

- **Kernel Linux**: 4.8 o superior.
- **Compilador**: `clang` y soporte LLVM.

Para instalar las herramientas necesarias (Sistemas basados en Debian/Ubuntu):
```bash
sudo apt install clang llvm libelf-dev libpcap-dev build-essential
sudo apt install linux-headers-$(uname -r) linux-tools-$(uname -r)
```
*(Nota: El código ha sido factorizado y estandarizado para no requerir cabeceras dependientes de la arquitectura del entorno o `libbpf-dev` de forma obligatoria).*

## Uso

### 1. Compilación

Para compilar el **Echo Server** (Respondedor Ping estándar):
```bash
clang -O2 -target bpf -D__x86_64__ -I/usr/include/x86_64-linux-gnu -c echo_server.c -o echo_server.o
```

Para compilar el **Honeypot** (Red Fantasma):
```bash
clang -O2 -target bpf -D__x86_64__ -I/usr/include/x86_64-linux-gnu -c ghost_honeypot.c -o ghost_honeypot.o
```

Para compilar el **TCP SYN Tarpit** (Agujero negro):
```bash
clang -O2 -target bpf -D__x86_64__ -I/usr/include/x86_64-linux-gnu -c tarpit.c -o tarpit.o
```

### 2. Carga en la Interfaz de Red

Sustituye `<interfaz>` por el nombre de tu tarjeta de red (ej. `eth0`, `enp3s0`). Ten en cuenta que solo se puede cargar un programa a la vez por interfaz.

Para cargar el **Echo Server**:
```bash
sudo ip link set dev <interfaz> xdp obj echo_server.o sec xdp
```

Para cargar el **Honeypot / Ghost Network**:
```bash
sudo ip link set dev <interfaz> xdp obj ghost_honeypot.o sec xdp
```

Para cargar el **TCP SYN Tarpit**:
```bash
sudo ip link set dev <interfaz> xdp obj tarpit.o sec xdp
```

### 3. Descarga (Desactivación)

Para limpiar la interfaz y devolver el procesamiento de los paquetes al sistema operativo convencional de Linux:
```bash
sudo ip link set dev <interfaz> xdp off
```
