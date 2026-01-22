#!/usr/bin/env python3
"""
Network Packet Sniffer with OSI Model Pygame Visualization
Real-time visualization of packets flowing through OSI layers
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

# OSI Layer Colors
OSI_COLORS = {
    7: RED,      # Application
    6: ORANGE,   # Presentation
    5: YELLOW,   # Session
    4: GREEN,    # Transport
    3: BLUE,     # Network
    2: PURPLE,   # Data Link
    1: PINK      # Physical
}

class PacketParticle:
    """Represents a packet particle flowing through OSI layers"""
    def __init__(self, packet_info, screen_width, screen_height):
        self.packet_info = packet_info
        self.x = screen_width // 2
        self.y = screen_height - 50  # Start at bottom (Physical layer)
        self.target_layer = 7  # Goal: Application layer
        self.current_layer = 1
        self.speed = 3
        self.color = self.get_protocol_color(packet_info['protocol'])
        self.size = 8
        self.alpha = 255
        self.completed = False
        self.layer_positions = self.calculate_layer_positions(screen_height)
        
    def get_protocol_color(self, protocol):
        """Get color based on protocol"""
        protocol_colors = {
            'HTTPS': GREEN,
            'HTTP': ORANGE,
            'TCP': BLUE,
            'UDP': CYAN,
            'DNS': PURPLE,
            'ICMP': PINK,
            'ARP': YELLOW,
            'SSH': RED,
            'FTP': (255, 140, 0)
        }
        return protocol_colors.get(protocol, WHITE)
    
    def calculate_layer_positions(self, screen_height):
        """Calculate Y positions for each OSI layer"""
        top_margin = 100
        layer_height = (screen_height - top_margin - 100) / 7
        positions = {}
        for i in range(1, 8):
            positions[i] = screen_height - 50 - (i * layer_height)
        return positions
    
    def update(self):
        """Update particle position"""
        if self.current_layer < self.target_layer:
            target_y = self.layer_positions[self.current_layer + 1]
            
            if abs(self.y - target_y) < self.speed:
                self.y = target_y
                self.current_layer += 1
            else:
                self.y -= self.speed
        elif self.current_layer >= self.target_layer:
            self.alpha -= 5
            if self.alpha <= 0:
                self.completed = True
    
    def draw(self, screen):
        """Draw the particle"""
        if self.alpha > 0:
            surf = pygame.Surface((self.size * 2, self.size * 2), pygame.SRCALPHA)
            pygame.draw.circle(surf, (*self.color, self.alpha), (self.size, self.size), self.size)
            screen.blit(surf, (self.x - self.size, self.y - self.size))

class OSIVisualization:
    """Main OSI Model Visualization"""
    def __init__(self, width=1200, height=800):
        self.width = width
        self.height = height
        self.screen = pygame.display.set_mode((width, height))
        pygame.display.set_caption("OSI Model Packet Visualizer - NSEC Cyber Security")
        self.clock = pygame.time.Clock()
        self.running = True
        
        self.particles = []
        self.packet_queue = queue.Queue()
        self.stats = {
            'total': 0,
            'protocols': {},
            'layers_reached': {i: 0 for i in range(1, 8)}
        }
        
        # Fonts
        self.title_font = pygame.font.Font(None, 48)
        self.layer_font = pygame.font.Font(None, 32)
        self.info_font = pygame.font.Font(None, 24)
        self.small_font = pygame.font.Font(None, 20)
        
        # OSI Layers info
        self.osi_layers = {
            7: "Application Layer (HTTP, HTTPS, DNS, FTP, SSH)",
            6: "Presentation Layer (SSL/TLS, Encryption)",
            5: "Session Layer (NetBIOS, RPC)",
            4: "Transport Layer (TCP, UDP)",
            3: "Network Layer (IP, ICMP, ARP)",
            2: "Data Link Layer (Ethernet, MAC)",
            1: "Physical Layer (Bits, Signals)"
        }
    
    def add_packet(self, packet_info):
        """Add packet to visualization queue"""
        self.packet_queue.put(packet_info)
        
        # Update stats
        self.stats['total'] += 1
        protocol = packet_info['protocol']
        self.stats['protocols'][protocol] = self.stats['protocols'].get(protocol, 0) + 1
    
    def draw_osi_layers(self):
        """Draw the OSI model layers"""
        layer_height = (self.height - 200) / 7
        x_start = 50
        x_end = self.width - 250
        
        for layer_num in range(7, 0, -1):
            y_pos = self.height - 50 - ((8 - layer_num) * layer_height)
            
            # Layer rectangle
            rect = pygame.Rect(x_start, y_pos - layer_height + 10, 
                             x_end - x_start, layer_height - 15)
            pygame.draw.rect(self.screen, OSI_COLORS[layer_num], rect, 3, border_radius=10)
            
            # Layer number and name
            layer_text = f"L{layer_num}"
            text_surf = self.layer_font.render(layer_text, True, OSI_COLORS[layer_num])
            self.screen.blit(text_surf, (x_start + 10, y_pos - layer_height + 20))
            
            # Layer description
            desc = self.osi_layers[layer_num]
            desc_surf = self.small_font.render(desc, True, LIGHT_GRAY)
            self.screen.blit(desc_surf, (x_start + 60, y_pos - layer_height + 25))
            
            # Packet count at this layer
            count = self.stats['layers_reached'][layer_num]
            count_surf = self.small_font.render(f"Pkts: {count}", True, WHITE)
            self.screen.blit(count_surf, (x_start + 10, y_pos - layer_height + 50))
    
    def draw_stats(self):
        """Draw statistics panel"""
        panel_x = self.width - 230
        panel_y = 20
        panel_width = 220
        panel_height = 400
        
        # Panel background
        pygame.draw.rect(self.screen, (30, 30, 30), 
                        (panel_x, panel_y, panel_width, panel_height), 
                        border_radius=10)
        pygame.draw.rect(self.screen, BLUE, 
                        (panel_x, panel_y, panel_width, panel_height), 3, 
                        border_radius=10)
        
        # Title
        title = self.info_font.render("Statistics", True, WHITE)
        self.screen.blit(title, (panel_x + 10, panel_y + 10))
        
        # Total packets
        total_text = self.small_font.render(f"Total Packets: {self.stats['total']}", 
                                           True, YELLOW)
        self.screen.blit(total_text, (panel_x + 10, panel_y + 45))
        
        # Active particles
        active_text = self.small_font.render(f"Active: {len(self.particles)}", 
                                            True, GREEN)
        self.screen.blit(active_text, (panel_x + 10, panel_y + 70))
        
        # Protocol breakdown
        proto_title = self.small_font.render("Protocols:", True, ORANGE)
        self.screen.blit(proto_title, (panel_x + 10, panel_y + 100))
        
        y_offset = 125
        for protocol, count in sorted(self.stats['protocols'].items(), 
                                     key=lambda x: x[1], reverse=True)[:10]:
            proto_text = self.small_font.render(f"{protocol}: {count}", 
                                               True, LIGHT_GRAY)
            self.screen.blit(proto_text, (panel_x + 10, panel_y + y_offset))
            y_offset += 25
    
    def draw_header(self):
        """Draw header"""
        title = self.title_font.render("OSI Model Packet Visualizer", True, CYAN)
        subtitle = self.info_font.render("NSEC Cyber Security Services", True, LIGHT_GRAY)
        
        self.screen.blit(title, (50, 20))
        self.screen.blit(subtitle, (50, 65))
    
    def draw_current_packet_info(self):
        """Draw current packet information"""
        if self.particles:
            latest = self.particles[-1]
            info = latest.packet_info
            
            y_base = self.height - 35
            info_text = (f"Latest: {info['src_ip']} → {info['dst_ip']} | "
                        f"{info['protocol']} | "
                        f"Layer {latest.current_layer}/7 | "
                        f"Size: {info['length']} bytes")
            
            text_surf = self.small_font.render(info_text, True, GREEN)
            self.screen.blit(text_surf, (50, y_base))
    
    def update(self):
        """Update visualization"""
        # Add new packets from queue
        while not self.packet_queue.empty():
            try:
                packet_info = self.packet_queue.get_nowait()
                particle = PacketParticle(packet_info, self.width, self.height)
                self.particles.append(particle)
            except queue.Empty:
                break
        
        # Update all particles
        for particle in self.particles[:]:
            particle.update()
            
            # Track which layer reached
            if particle.current_layer > 0:
                self.stats['layers_reached'][particle.current_layer] = \
                    self.stats['layers_reached'].get(particle.current_layer, 0) + 1
            
            if particle.completed:
                self.particles.remove(particle)
    
    def draw(self):
        """Draw everything"""
        self.screen.fill(BLACK)
        
        self.draw_header()
        self.draw_osi_layers()
        self.draw_stats()
        self.draw_current_packet_info()
        
        # Draw all particles
        for particle in self.particles:
            particle.draw(self.screen)
        
        pygame.display.flip()
    
    def run(self):
        """Main visualization loop"""
        while self.running:
            for event in pygame.event.get():
                if event.type == pygame.QUIT:
                    self.running = False
                elif event.type == pygame.KEYDOWN:
                    if event.key == pygame.K_ESCAPE:
                        self.running = False
            
            self.update()
            self.draw()
            self.clock.tick(60)  # 60 FPS
        
        pygame.quit()

class PacketSniffer:
    """Packet sniffer that feeds visualization"""
    def __init__(self, visualization, interface=None, max_packets=200):
        self.visualization = visualization
        self.interface = interface
        self.max_packets = max_packets
        self.packet_count = 0
        self.running = False
    
    def packet_callback(self, packet):
        """Process each captured packet"""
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
            
            # IP Layer
            if packet.haslayer(IP):
                packet_info['src_ip'] = packet[IP].src
                packet_info['dst_ip'] = packet[IP].dst
                
                # TCP
                if packet.haslayer(TCP):
                    packet_info['protocol'] = 'TCP'
                    packet_info['src_port'] = packet[TCP].sport
                    packet_info['dst_port'] = packet[TCP].dport
                    
                    # Identify services
                    if packet[TCP].dport == 80 or packet[TCP].sport == 80:
                        packet_info['protocol'] = 'HTTP'
                    elif packet[TCP].dport == 443 or packet[TCP].sport == 443:
                        packet_info['protocol'] = 'HTTPS'
                    elif packet[TCP].dport == 22 or packet[TCP].sport == 22:
                        packet_info['protocol'] = 'SSH'
                    elif packet[TCP].dport == 21 or packet[TCP].sport == 21:
                        packet_info['protocol'] = 'FTP'
                
                # UDP
                elif packet.haslayer(UDP):
                    packet_info['protocol'] = 'UDP'
                    packet_info['src_port'] = packet[UDP].sport
                    packet_info['dst_port'] = packet[UDP].dport
                    
                    if packet[UDP].dport == 53 or packet[UDP].sport == 53:
                        packet_info['protocol'] = 'DNS'
                
                # ICMP
                elif packet.haslayer(ICMP):
                    packet_info['protocol'] = 'ICMP'
            
            # ARP
            elif packet.haslayer(ARP):
                packet_info['protocol'] = 'ARP'
                packet_info['src_ip'] = packet[ARP].psrc
                packet_info['dst_ip'] = packet[ARP].pdst
            
            # Add to visualization
            self.visualization.add_packet(packet_info)
            self.packet_count += 1
            
            # Print to console
            print(f"[{self.packet_count:04d}] {packet_info['timestamp']} | "
                  f"{packet_info['src_ip']:15} → {packet_info['dst_ip']:15} | "
                  f"{packet_info['protocol']:8} | Len: {packet_info['length']:5}")
            
            if self.packet_count >= self.max_packets:
                self.running = False
                
        except Exception as e:
            print(f"Error processing packet: {e}")
    
    def start_sniffing(self):
        """Start capturing packets"""
        print(f"\n{'='*80}")
        print(f"Starting packet capture on interface: {self.interface or 'default'}")
        print(f"Capturing up to {self.max_packets} packets...")
        print(f"Close the Pygame window or press ESC to stop")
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
            print("\n❌ Error: Permission denied. Run with sudo:")
            print("   sudo python3 osi_packet_visualizer.py")
        except Exception as e:
            print(f"\n❌ Error: {e}")

def main():
    print("""
    ╔═══════════════════════════════════════════════════════════════╗
    ║         OSI Model Packet Visualizer with Pygame              ║
    ║              NSEC Cyber Security Services                    ║
    ║         For Authorized Local Network Monitoring Only         ║
    ╚═══════════════════════════════════════════════════════════════╝
    """)
    
    # Show available interfaces
    print("\n📡 Available Network Interfaces:")
    interfaces = scapy.get_if_list()
    for i, iface in enumerate(interfaces, 1):
        print(f"   {i}. {iface}")
    
    # User input
    print("\n⚙️  Configuration:")
    iface_choice = input(f"   Select interface (1-{len(interfaces)}) or press Enter for default: ").strip()
    
    if iface_choice and iface_choice.isdigit() and 1 <= int(iface_choice) <= len(interfaces):
        selected_interface = interfaces[int(iface_choice) - 1]
    else:
        selected_interface = None
    
    max_packets = input("   Max packets to capture (default: 200): ").strip()
    max_packets = int(max_packets) if max_packets.isdigit() else 200
    
    # Create visualization
    print("\n🎮 Starting OSI Model Visualization...")
    visualization = OSIVisualization()
    
    # Create sniffer in separate thread
    sniffer = PacketSniffer(visualization, selected_interface, max_packets)
    sniffer_thread = threading.Thread(target=sniffer.start_sniffing, daemon=True)
    sniffer_thread.start()
    
    # Run visualization (blocking)
    visualization.run()
    
    print("\n✅ Visualization closed. Packet capture stopped.")
    print(f"📊 Total packets captured: {visualization.stats['total']}")

if __name__ == "__main__":
    main()
