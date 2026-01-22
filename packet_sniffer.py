#!/usr/bin/env python3
"""
Network Packet Sniffer with Visualization
For authorized local network monitoring only
Author: Educational purposes - NSEC Cyber Security Services
"""

import scapy.all as scapy
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import Ether, ARP
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from datetime import datetime
import threading
import time
import warnings
warnings.filterwarnings('ignore')

# Set seaborn style
sns.set_theme(style="darkgrid")
sns.set_palette("husl")

class PacketSniffer:
    def __init__(self, interface=None):
        self.interface = interface
        self.packets_data = []
        self.running = False
        self.packet_count = 0
        
    def packet_callback(self, packet):
        """Process each captured packet"""
        try:
            packet_info = {
                'timestamp': datetime.now().strftime('%H:%M:%S.%f')[:-3],
                'src_mac': 'N/A',
                'dst_mac': 'N/A',
                'src_ip': 'N/A',
                'dst_ip': 'N/A',
                'protocol': 'Unknown',
                'length': len(packet),
                'src_port': 'N/A',
                'dst_port': 'N/A',
                'info': ''
            }
            
            # Ethernet Layer
            if packet.haslayer(Ether):
                packet_info['src_mac'] = packet[Ether].src
                packet_info['dst_mac'] = packet[Ether].dst
            
            # IP Layer
            if packet.haslayer(IP):
                packet_info['src_ip'] = packet[IP].src
                packet_info['dst_ip'] = packet[IP].dst
                
                # TCP
                if packet.haslayer(TCP):
                    packet_info['protocol'] = 'TCP'
                    packet_info['src_port'] = packet[TCP].sport
                    packet_info['dst_port'] = packet[TCP].dport
                    packet_info['info'] = f"TCP {packet[TCP].sport} → {packet[TCP].dport}"
                    
                    # Identify common services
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
                    packet_info['info'] = f"UDP {packet[UDP].sport} → {packet[UDP].dport}"
                    
                    # DNS
                    if packet[UDP].dport == 53 or packet[UDP].sport == 53:
                        packet_info['protocol'] = 'DNS'
                
                # ICMP
                elif packet.haslayer(ICMP):
                    packet_info['protocol'] = 'ICMP'
                    packet_info['info'] = f"ICMP Type {packet[ICMP].type}"
            
            # ARP
            elif packet.haslayer(ARP):
                packet_info['protocol'] = 'ARP'
                packet_info['src_ip'] = packet[ARP].psrc
                packet_info['dst_ip'] = packet[ARP].pdst
                packet_info['info'] = f"ARP: {packet[ARP].psrc} → {packet[ARP].pdst}"
            
            self.packets_data.append(packet_info)
            self.packet_count += 1
            
            # Print packet info (Wireshark-style)
            print(f"[{self.packet_count:04d}] {packet_info['timestamp']} | "
                  f"{packet_info['src_ip']:15} → {packet_info['dst_ip']:15} | "
                  f"{packet_info['protocol']:8} | "
                  f"Len: {packet_info['length']:5} | "
                  f"{packet_info['info']}")
            
        except Exception as e:
            print(f"Error processing packet: {e}")
    
    def start_sniffing(self, count=100, timeout=60):
        """Start capturing packets"""
        print(f"\n{'='*80}")
        print(f"Starting packet capture on interface: {self.interface or 'default'}")
        print(f"Capturing {count} packets or timeout in {timeout} seconds...")
        print(f"{'='*80}\n")
        print(f"{'No.':<6} {'Time':<13} | {'Source IP':^15} → {'Dest IP':^15} | {'Protocol':<8} | {'Length':<6} | Info")
        print(f"{'-'*80}")
        
        self.running = True
        
        try:
            scapy.sniff(
                iface=self.interface,
                prn=self.packet_callback,
                count=count,
                timeout=timeout,
                store=False
            )
        except PermissionError:
            print("\n❌ Error: Permission denied. Run with sudo/administrator privileges:")
            print("   sudo python3 packet_sniffer.py")
            return
        except Exception as e:
            print(f"\n❌ Error: {e}")
            return
        finally:
            self.running = False
            print(f"\n{'='*80}")
            print(f"Capture complete. Total packets captured: {self.packet_count}")
            print(f"{'='*80}\n")
    
    def create_visualizations(self):
        """Create Seaborn visualizations of captured packets"""
        if not self.packets_data:
            print("No packets to visualize!")
            return
        
        df = pd.DataFrame(self.packets_data)
        
        # Create figure with subplots
        fig = plt.figure(figsize=(16, 10))
        fig.suptitle('Network Packet Analysis Dashboard', fontsize=16, fontweight='bold')
        
        # 1. Protocol Distribution (Pie Chart)
        ax1 = plt.subplot(2, 3, 1)
        protocol_counts = df['protocol'].value_counts()
        colors = sns.color_palette('husl', len(protocol_counts))
        ax1.pie(protocol_counts.values, labels=protocol_counts.index, autopct='%1.1f%%',
                colors=colors, startangle=90)
        ax1.set_title('Protocol Distribution', fontweight='bold')
        
        # 2. Protocol Count (Bar Chart)
        ax2 = plt.subplot(2, 3, 2)
        sns.countplot(data=df, y='protocol', order=df['protocol'].value_counts().index, 
                     palette='husl', ax=ax2)
        ax2.set_title('Packets by Protocol', fontweight='bold')
        ax2.set_xlabel('Count')
        ax2.set_ylabel('Protocol')
        
        # 3. Packet Length Distribution
        ax3 = plt.subplot(2, 3, 3)
        sns.histplot(data=df, x='length', bins=30, kde=True, color='skyblue', ax=ax3)
        ax3.set_title('Packet Length Distribution', fontweight='bold')
        ax3.set_xlabel('Packet Length (bytes)')
        ax3.set_ylabel('Frequency')
        
        # 4. Top Source IPs
        ax4 = plt.subplot(2, 3, 4)
        top_src = df[df['src_ip'] != 'N/A']['src_ip'].value_counts().head(10)
        sns.barplot(x=top_src.values, y=top_src.index, palette='viridis', ax=ax4)
        ax4.set_title('Top 10 Source IP Addresses', fontweight='bold')
        ax4.set_xlabel('Packet Count')
        ax4.set_ylabel('Source IP')
        
        # 5. Top Destination IPs
        ax5 = plt.subplot(2, 3, 5)
        top_dst = df[df['dst_ip'] != 'N/A']['dst_ip'].value_counts().head(10)
        sns.barplot(x=top_dst.values, y=top_dst.index, palette='rocket', ax=ax5)
        ax5.set_title('Top 10 Destination IP Addresses', fontweight='bold')
        ax5.set_xlabel('Packet Count')
        ax5.set_ylabel('Destination IP')
        
        # 6. Traffic Flow Heatmap (Source to Destination)
        ax6 = plt.subplot(2, 3, 6)
        # Create communication matrix
        comm_matrix = df[df['src_ip'] != 'N/A'].groupby(['src_ip', 'dst_ip']).size().reset_index(name='count')
        top_comms = comm_matrix.nlargest(20, 'count')
        
        if not top_comms.empty:
            pivot_table = top_comms.pivot_table(values='count', 
                                               index='src_ip', 
                                               columns='dst_ip', 
                                               fill_value=0)
            sns.heatmap(pivot_table, annot=True, fmt='g', cmap='YlOrRd', ax=ax6, cbar_kws={'label': 'Packet Count'})
            ax6.set_title('Communication Heatmap (Top Connections)', fontweight='bold')
            ax6.set_xlabel('Destination IP')
            ax6.set_ylabel('Source IP')
        else:
            ax6.text(0.5, 0.5, 'No IP communications detected', 
                    ha='center', va='center', fontsize=12)
            ax6.set_title('Communication Heatmap', fontweight='bold')
        
        plt.tight_layout()
        
        # Save the visualization
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f'packet_analysis_{timestamp}.png'
        plt.savefig(filename, dpi=300, bbox_inches='tight')
        print(f"\n✅ Visualization saved: {filename}")
        
        plt.show()
        
        # Additional statistics
        print("\n📊 Packet Capture Statistics:")
        print(f"   Total Packets: {len(df)}")
        print(f"   Protocols: {df['protocol'].nunique()}")
        print(f"   Unique Source IPs: {df[df['src_ip'] != 'N/A']['src_ip'].nunique()}")
        print(f"   Unique Dest IPs: {df[df['dst_ip'] != 'N/A']['dst_ip'].nunique()}")
        print(f"   Avg Packet Size: {df['length'].mean():.2f} bytes")
        print(f"   Total Data: {df['length'].sum() / 1024:.2f} KB")
        
        return df

def main():
    print("""
    ╔═══════════════════════════════════════════════════════════════╗
    ║         Network Packet Sniffer with Visualization           ║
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
    
    packet_count = input("   Number of packets to capture (default: 100): ").strip()
    packet_count = int(packet_count) if packet_count.isdigit() else 100
    
    timeout = input("   Timeout in seconds (default: 60): ").strip()
    timeout = int(timeout) if timeout.isdigit() else 60
    
    # Create sniffer instance
    sniffer = PacketSniffer(interface=selected_interface)
    
    # Start sniffing
    sniffer.start_sniffing(count=packet_count, timeout=timeout)
    
    # Create visualizations
    if sniffer.packets_data:
        print("\n📈 Generating visualizations...")
        df = sniffer.create_visualizations()
        
        # Save data to CSV
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        csv_filename = f'packet_data_{timestamp}.csv'
        df.to_csv(csv_filename, index=False)
        print(f"✅ Packet data saved: {csv_filename}")
    else:
        print("\n⚠️  No packets captured. Check your network connection and permissions.")

if __name__ == "__main__":
    main()
