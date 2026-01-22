#!/usr/bin/env python3
"""
Neural Network Style Packet Visualizer
Packets flow through interconnected nodes like neural signals
OSI layers represented as neural network layers
For authorized local network monitoring only
Author: NSEC Cyber Security Services - Lando
"""

import pygame
import scapy.all as scapy
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import Ether, ARP
from datetime import datetime
import threading
import queue
import random
import math
import sys

# Initialize Pygame
pygame.init()

# Colors
BLACK = (0, 0, 0)
WHITE = (255, 255, 255)
RED = (220, 53, 69)
BLUE = (13, 110, 253)
GREEN = (25, 135, 84)
YELLOW = (255, 193, 7)
PURPLE = (111, 66, 193)
ORANGE = (253, 126, 20)
CYAN = (13, 202, 240)
PINK = (214, 51, 132)
GRAY = (108, 117, 125)
LIGHT_GRAY = (222, 226, 230)
DARK_GRAY = (52, 58, 64)

# Protocol colors
PROTOCOL_COLORS = {
    'HTTPS': (46, 204, 113),  # Green
    'HTTP': (230, 126, 34),   # Orange
    'TCP': (52, 152, 219),    # Blue
    'UDP': (155, 89, 182),    # Purple
    'DNS': (241, 196, 15),    # Yellow
    'ICMP': (231, 76, 60),    # Red
    'ARP': (26, 188, 156),    # Turquoise
    'SSH': (192, 57, 43),     # Dark Red
    'FTP': (243, 156, 18),    # Dark Orange
    'Unknown': GRAY
}

class Neuron:
    """Represents a neuron/node in the network"""
    def __init__(self, x, y, layer, node_id):
        self.x = x
        self.y = y
        self.layer = layer
        self.node_id = node_id
        self.radius = 15
        self.color = BLUE
        self.activation = 0.0  # 0 to 1
        self.pulse_timer = 0
        self.connections = []
        
    def add_connection(self, target_neuron):
        """Add connection to another neuron"""
        self.connections.append(target_neuron)
    
    def activate(self, strength=1.0):
        """Activate this neuron"""
        self.activation = min(1.0, self.activation + strength)
        self.pulse_timer = 30  # frames
    
    def update(self):
        """Update neuron state"""
        if self.activation > 0:
            self.activation -= 0.02
            self.activation = max(0, self.activation)
        
        if self.pulse_timer > 0:
            self.pulse_timer -= 1
    
    def draw(self, screen):
        """Draw the neuron"""
        # Glow effect when activated
        if self.activation > 0:
            glow_radius = self.radius + int(10 * self.activation)
            glow_surface = pygame.Surface((glow_radius * 2, glow_radius * 2), pygame.SRCALPHA)
            alpha = int(100 * self.activation)
            pygame.draw.circle(glow_surface, (*self.color, alpha), 
                             (glow_radius, glow_radius), glow_radius)
            screen.blit(glow_surface, (self.x - glow_radius, self.y - glow_radius))
        
        # Main neuron circle
        intensity = int(155 + 100 * self.activation)
        active_color = tuple(min(255, c + intensity - 155) for c in self.color)
        pygame.draw.circle(screen, active_color, (int(self.x), int(self.y)), self.radius)
        pygame.draw.circle(screen, WHITE, (int(self.x), int(self.y)), self.radius, 2)
        
        # Pulse ring
        if self.pulse_timer > 0:
            pulse_radius = self.radius + (30 - self.pulse_timer)
            pulse_alpha = int(255 * (self.pulse_timer / 30))
            pulse_surface = pygame.Surface((pulse_radius * 2, pulse_radius * 2), pygame.SRCALPHA)
            pygame.draw.circle(pulse_surface, (*CYAN, pulse_alpha), 
                             (pulse_radius, pulse_radius), pulse_radius, 2)
            screen.blit(pulse_surface, (self.x - pulse_radius, self.y - pulse_radius))

class Signal:
    """Represents a packet signal traveling between neurons"""
    def __init__(self, start_neuron, end_neuron, packet_info):
        self.start = start_neuron
        self.end = end_neuron
        self.packet_info = packet_info
        self.progress = 0.0
        self.speed = 0.03
        self.color = PROTOCOL_COLORS.get(packet_info['protocol'], WHITE)
        self.completed = False
        
    def update(self):
        """Update signal position"""
        self.progress += self.speed
        if self.progress >= 1.0:
            self.end.activate(0.8)
            self.completed = True
    
    def draw(self, screen):
        """Draw the traveling signal"""
        if self.progress < 1.0:
            # Calculate current position
            x = self.start.x + (self.end.x - self.start.x) * self.progress
            y = self.start.y + (self.end.y - self.start.y) * self.progress
            
            # Draw signal particle
            size = 8
            pygame.draw.circle(screen, self.color, (int(x), int(y)), size)
            pygame.draw.circle(screen, WHITE, (int(x), int(y)), size, 1)
            
            # Trail effect
            for i in range(3):
                trail_progress = max(0, self.progress - (i + 1) * 0.05)
                if trail_progress > 0:
                    tx = self.start.x + (self.end.x - self.start.x) * trail_progress
                    ty = self.start.y + (self.end.y - self.start.y) * trail_progress
                    alpha = 255 - (i * 80)
                    trail_size = size - (i * 2)
                    if trail_size > 0:
                        trail_surface = pygame.Surface((trail_size * 2, trail_size * 2), pygame.SRCALPHA)
                        pygame.draw.circle(trail_surface, (*self.color, alpha), 
                                         (trail_size, trail_size), trail_size)
                        screen.blit(trail_surface, (tx - trail_size, ty - trail_size))

class NeuralNetworkVisualizer:
    """Main neural network visualization"""
    def __init__(self, width=1400, height=900):
        self.width = width
        self.height = height
        self.screen = pygame.display.set_mode((width, height))
        pygame.display.set_caption("Neural Network Packet Visualizer - NSEC Cyber Security")
        self.clock = pygame.time.Clock()
        self.running = True
        
        # Network structure
        self.layers = []  # List of lists of neurons
        self.neurons = []  # Flat list of all neurons
        self.connections = []  # List of (neuron1, neuron2) tuples
        self.signals = []  # Active signals
        self.packet_queue = queue.Queue()
        
        # Stats
        self.stats = {
            'total': 0,
            'protocols': {},
            'active_signals': 0
        }
        
        # Fonts
        self.title_font = pygame.font.Font(None, 48)
        self.layer_font = pygame.font.Font(None, 28)
        self.info_font = pygame.font.Font(None, 24)
        self.small_font = pygame.font.Font(None, 20)
        
        # OSI Layer info
        self.layer_names = [
            "Physical Layer",
            "Data Link Layer", 
            "Network Layer",
            "Transport Layer",
            "Session Layer",
            "Presentation Layer",
            "Application Layer"
        ]
        
        # Create neural network structure
        self.create_network()
    
    def create_network(self):
        """Create the neural network structure for OSI model"""
        # Define neurons per layer (OSI layers 1-7)
        neurons_per_layer = [5, 6, 7, 8, 7, 6, 5]
        
        layer_spacing = (self.width - 300) / (len(neurons_per_layer) + 1)
        start_x = 150
        
        node_id = 0
        
        for layer_idx, neuron_count in enumerate(neurons_per_layer):
            layer = []
            x = start_x + (layer_idx + 1) * layer_spacing
            
            # Calculate vertical spacing for this layer
            vertical_spacing = (self.height - 200) / (neuron_count + 1)
            
            for neuron_idx in range(neuron_count):
                y = 100 + (neuron_idx + 1) * vertical_spacing
                neuron = Neuron(x, y, layer_idx, node_id)
                
                # Color based on layer
                layer_colors = [PINK, PURPLE, BLUE, GREEN, YELLOW, ORANGE, RED]
                neuron.color = layer_colors[layer_idx]
                
                layer.append(neuron)
                self.neurons.append(neuron)
                node_id += 1
            
            self.layers.append(layer)
        
        # Create connections between layers
        for layer_idx in range(len(self.layers) - 1):
            current_layer = self.layers[layer_idx]
            next_layer = self.layers[layer_idx + 1]
            
            for neuron1 in current_layer:
                # Connect to 2-3 random neurons in next layer
                connections_count = random.randint(2, min(3, len(next_layer)))
                targets = random.sample(next_layer, connections_count)
                
                for neuron2 in targets:
                    neuron1.add_connection(neuron2)
                    self.connections.append((neuron1, neuron2))
    
    def add_packet(self, packet_info):
        """Add packet to visualization"""
        self.packet_queue.put(packet_info)
        
        # Update stats
        self.stats['total'] += 1
        protocol = packet_info['protocol']
        self.stats['protocols'][protocol] = self.stats['protocols'].get(protocol, 0) + 1
    
    def inject_packet(self, packet_info):
        """Inject packet into the neural network"""
        # Start from first layer (Physical)
        if self.layers:
            # Pick a random starting neuron in first layer
            start_neuron = random.choice(self.layers[0])
            start_neuron.activate(1.0)
            
            # Create signal path through network
            current_layer_idx = 0
            current_neuron = start_neuron
            
            # Determine how far packet goes (based on protocol)
            protocol = packet_info['protocol']
            if protocol in ['ARP', 'Unknown']:
                max_layer = 2  # Stop at Network layer
            elif protocol in ['ICMP']:
                max_layer = 3  # Stop at Transport layer
            elif protocol in ['TCP', 'UDP']:
                max_layer = 4  # Stop at Session layer
            else:
                max_layer = 6  # Go all the way to Application layer
            
            # Create signal path
            for layer_idx in range(current_layer_idx, min(max_layer, len(self.layers) - 1)):
                if current_neuron.connections:
                    next_neuron = random.choice(current_neuron.connections)
                    signal = Signal(current_neuron, next_neuron, packet_info)
                    self.signals.append(signal)
                    current_neuron = next_neuron
    
    def draw_connections(self):
        """Draw connections between neurons"""
        for neuron1, neuron2 in self.connections:
            # Calculate activation strength
            strength = (neuron1.activation + neuron2.activation) / 2
            
            if strength > 0.1:
                alpha = int(100 + 155 * strength)
                color = (*CYAN, alpha)
            else:
                alpha = 30
                color = (*DARK_GRAY, alpha)
            
            # Draw line
            line_surface = pygame.Surface((self.width, self.height), pygame.SRCALPHA)
            pygame.draw.line(line_surface, color, 
                           (int(neuron1.x), int(neuron1.y)), 
                           (int(neuron2.x), int(neuron2.y)), 1)
            self.screen.blit(line_surface, (0, 0))
    
    def draw_layer_labels(self):
        """Draw OSI layer labels"""
        if self.layers:
            for idx, (layer, name) in enumerate(zip(self.layers, self.layer_names)):
                if layer:
                    x = layer[0].x
                    y = 50
                    
                    # Layer number and name
                    text = f"L{idx + 1}: {name}"
                    text_surf = self.small_font.render(text, True, LIGHT_GRAY)
                    
                    # Center text above layer
                    text_rect = text_surf.get_rect(center=(x, y))
                    self.screen.blit(text_surf, text_rect)
    
    def draw_stats(self):
        """Draw statistics panel"""
        panel_x = self.width - 280
        panel_y = 100
        panel_width = 270
        panel_height = 500
        
        # Panel background
        pygame.draw.rect(self.screen, (20, 20, 20), 
                        (panel_x, panel_y, panel_width, panel_height), 
                        border_radius=10)
        pygame.draw.rect(self.screen, CYAN, 
                        (panel_x, panel_y, panel_width, panel_height), 3, 
                        border_radius=10)
        
        # Title
        title = self.info_font.render("Network Stats", True, CYAN)
        self.screen.blit(title, (panel_x + 10, panel_y + 10))
        
        # Stats
        y_offset = panel_y + 45
        
        stats_text = [
            f"Total Packets: {self.stats['total']}",
            f"Active Signals: {len(self.signals)}",
            f"Network Nodes: {len(self.neurons)}",
            f"Connections: {len(self.connections)}"
        ]
        
        colors = [YELLOW, GREEN, BLUE, PURPLE]
        for i, (text, color) in enumerate(zip(stats_text, colors)):
            surf = self.small_font.render(text, True, color)
            self.screen.blit(surf, (panel_x + 10, y_offset + i * 30))
        
        # Protocol breakdown
        y_offset += 140
        proto_title = self.info_font.render("Protocols", True, ORANGE)
        self.screen.blit(proto_title, (panel_x + 10, y_offset))
        
        y_offset += 35
        for protocol, count in sorted(self.stats['protocols'].items(), 
                                     key=lambda x: x[1], reverse=True)[:8]:
            color = PROTOCOL_COLORS.get(protocol, WHITE)
            
            # Protocol name with colored indicator
            pygame.draw.circle(self.screen, color, (panel_x + 20, y_offset + 7), 5)
            proto_text = self.small_font.render(f"{protocol}: {count}", True, LIGHT_GRAY)
            self.screen.blit(proto_text, (panel_x + 35, y_offset))
            y_offset += 25
    
    def draw_header(self):
        """Draw header"""
        title = self.title_font.render("Neural Network Packet Visualizer", True, CYAN)
        subtitle = self.info_font.render("NSEC Cyber Security Services - OSI Model Neural Flow", 
                                        True, LIGHT_GRAY)
        
        self.screen.blit(title, (50, 10))
        self.screen.blit(subtitle, (50, 55))
    
    def draw_current_packet(self):
        """Draw latest packet info"""
        if self.signals and len(self.signals) > 0:
            latest = self.signals[-1]
            info = latest.packet_info
            
            text = (f"Latest: {info['src_ip']} → {info['dst_ip']} | "
                   f"{info['protocol']} | {info['length']} bytes")
            
            color = PROTOCOL_COLORS.get(info['protocol'], WHITE)
            surf = self.small_font.render(text, True, color)
            self.screen.blit(surf, (50, self.height - 30))
    
    def update(self):
        """Update visualization"""
        # Process packet queue
        packets_this_frame = 0
        while not self.packet_queue.empty() and packets_this_frame < 2:
            try:
                packet_info = self.packet_queue.get_nowait()
                self.inject_packet(packet_info)
                packets_this_frame += 1
            except queue.Empty:
                break
        
        # Update all neurons
        for neuron in self.neurons:
            neuron.update()
        
        # Update all signals
        for signal in self.signals[:]:
            signal.update()
            if signal.completed:
                self.signals.remove(signal)
        
        self.stats['active_signals'] = len(self.signals)
    
    def draw(self):
        """Draw everything"""
        self.screen.fill(BLACK)
        
        # Draw in layers
        self.draw_connections()
        self.draw_layer_labels()
        
        for neuron in self.neurons:
            neuron.draw(self.screen)
        
        for signal in self.signals:
            signal.draw(self.screen)
        
        self.draw_header()
        self.draw_stats()
        self.draw_current_packet()
        
        pygame.display.flip()
    
    def run(self):
        """Main loop"""
        while self.running:
            for event in pygame.event.get():
                if event.type == pygame.QUIT:
                    self.running = False
                elif event.type == pygame.KEYDOWN:
                    if event.key == pygame.K_ESCAPE:
                        self.running = False
            
            self.update()
            self.draw()
            self.clock.tick(60)
        
        pygame.quit()

class PacketSniffer:
    """Packet sniffer"""
    def __init__(self, visualization, interface=None, max_packets=300):
        self.visualization = visualization
        self.interface = interface
        self.max_packets = max_packets
        self.packet_count = 0
        self.running = False
    
    def packet_callback(self, packet):
        """Process packet"""
        try:
            packet_info = {
                'timestamp': datetime.now().strftime('%H:%M:%S.%f')[:-3],
                'src_ip': 'N/A',
                'dst_ip': 'N/A',
                'protocol': 'Unknown',
                'length': len(packet),
                'src_port': 'N/A',
                'dst_port': 'N/A',
            }
            
            if packet.haslayer(IP):
                packet_info['src_ip'] = packet[IP].src
                packet_info['dst_ip'] = packet[IP].dst
                
                if packet.haslayer(TCP):
                    packet_info['protocol'] = 'TCP'
                    packet_info['src_port'] = packet[TCP].sport
                    packet_info['dst_port'] = packet[TCP].dport
                    
                    if packet[TCP].dport == 80 or packet[TCP].sport == 80:
                        packet_info['protocol'] = 'HTTP'
                    elif packet[TCP].dport == 443 or packet[TCP].sport == 443:
                        packet_info['protocol'] = 'HTTPS'
                    elif packet[TCP].dport == 22 or packet[TCP].sport == 22:
                        packet_info['protocol'] = 'SSH'
                    elif packet[TCP].dport == 21 or packet[TCP].sport == 21:
                        packet_info['protocol'] = 'FTP'
                
                elif packet.haslayer(UDP):
                    packet_info['protocol'] = 'UDP'
                    packet_info['src_port'] = packet[UDP].sport
                    packet_info['dst_port'] = packet[UDP].dport
                    
                    if packet[UDP].dport == 53 or packet[UDP].sport == 53:
                        packet_info['protocol'] = 'DNS'
                
                elif packet.haslayer(ICMP):
                    packet_info['protocol'] = 'ICMP'
            
            elif packet.haslayer(ARP):
                packet_info['protocol'] = 'ARP'
                packet_info['src_ip'] = packet[ARP].psrc
                packet_info['dst_ip'] = packet[ARP].pdst
            
            self.visualization.add_packet(packet_info)
            self.packet_count += 1
            
            print(f"[{self.packet_count:04d}] {packet_info['timestamp']} | "
                  f"{packet_info['src_ip']:15} → {packet_info['dst_ip']:15} | "
                  f"{packet_info['protocol']:8} | Len: {packet_info['length']:5}")
            
            if self.packet_count >= self.max_packets:
                self.running = False
                
        except Exception as e:
            print(f"Error: {e}")
    
    def start_sniffing(self):
        """Start capture"""
        print(f"\n{'='*80}")
        print(f"Starting packet capture on interface: {self.interface or 'default'}")
        print(f"Capturing up to {self.max_packets} packets...")
        print(f"Close window or press ESC to stop")
        print(f"{'='*80}\n")
        
        self.running = True
        
        try:
            scapy.sniff(
                iface=self.interface,
                prn=self.packet_callback,
                stop_filter=lambda x: not self.running or not self.visualization.running,
                store=False
            )
        except PermissionError:
            print("\n❌ Error: Run with sudo/administrator privileges")
        except Exception as e:
            print(f"\n❌ Error: {e}")

def main():
    print("""
    ╔═══════════════════════════════════════════════════════════════╗
    ║      Neural Network Packet Visualizer with Pygame           ║
    ║              NSEC Cyber Security Services                    ║
    ║         For Authorized Local Network Monitoring Only         ║
    ╚═══════════════════════════════════════════════════════════════╝
    """)
    
    print("\n📡 Available Network Interfaces:")
    interfaces = scapy.get_if_list()
    for i, iface in enumerate(interfaces, 1):
        print(f"   {i}. {iface}")
    
    print("\n⚙️  Configuration:")
    iface_choice = input(f"   Select interface (1-{len(interfaces)}) or press Enter for default: ").strip()
    
    if iface_choice and iface_choice.isdigit() and 1 <= int(iface_choice) <= len(interfaces):
        selected_interface = interfaces[int(iface_choice) - 1]
    else:
        selected_interface = None
    
    max_packets = input("   Max packets to capture (default: 300): ").strip()
    max_packets = int(max_packets) if max_packets.isdigit() else 300
    
    print("\n🧠 Starting Neural Network Visualization...")
    visualization = NeuralNetworkVisualizer()
    
    sniffer = PacketSniffer(visualization, selected_interface, max_packets)
    sniffer_thread = threading.Thread(target=sniffer.start_sniffing, daemon=True)
    sniffer_thread.start()
    
    visualization.run()
    
    print("\n✅ Visualization closed.")
    print(f"📊 Total packets: {visualization.stats['total']}")

if __name__ == "__main__":
    main()
