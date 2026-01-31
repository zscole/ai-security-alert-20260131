#!/usr/bin/env python3
"""
AI Trade Secret Security Scanner
Proof-of-Concept based on the Ding case revelations

This scanner identifies potential exposure points for AI infrastructure trade secrets
based on the types of information that was stolen in the historic Google case.
"""

import os
import re
import json
import hashlib
from datetime import datetime
from pathlib import Path
import argparse

class AISecurityScanner:
    def __init__(self):
        self.risk_patterns = {
            'tensor_processing': [
                r'TPU|tensor.processing.unit',
                r'custom.chip.architecture',
                r'AI.chip.design',
                r'processing.unit.specs'
            ],
            'gpu_systems': [
                r'GPU.cluster.config',
                r'graphics.processing.setup',
                r'CUDA.architecture',
                r'parallel.processing.design'
            ],
            'chip_communication': [
                r'inter.chip.protocol',
                r'processor.coordination',
                r'chip.mesh.network',
                r'silicon.interconnect'
            ],
            'orchestration_software': [
                r'distributed.training.config',
                r'cluster.management.system',
                r'workload.orchestrator',
                r'training.scheduler'
            ],
            'smartnic_tech': [
                r'smart.NIC|smartnic',
                r'network.interface.card',
                r'high.speed.networking',
                r'datacenter.networking'
            ],
            'supercomputer_architecture': [
                r'AI.supercomputer',
                r'large.scale.training',
                r'petaflop.computing',
                r'exascale.architecture'
            ]
        }
        
        self.sensitive_file_patterns = [
            '*.yaml', '*.json', '*.config', '*.conf',
            '*.py', '*.cpp', '*.h', '*.proto',
            '*.md', '*.txt', '*.doc*', '*.pdf'
        ]
        
        self.results = {
            'scan_time': datetime.now().isoformat(),
            'high_risk_files': [],
            'risk_summary': {},
            'recommendations': []
        }

    def scan_file(self, filepath):
        """Scan a single file for AI trade secret patterns"""
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read().lower()
                
            risks = {}
            for category, patterns in self.risk_patterns.items():
                matches = []
                for pattern in patterns:
                    if re.search(pattern, content, re.IGNORECASE | re.DOTALL):
                        matches.append(pattern)
                
                if matches:
                    risks[category] = matches
            
            return risks if risks else None
            
        except Exception as e:
            print(f"Error scanning {filepath}: {e}")
            return None

    def scan_directory(self, directory):
        """Recursively scan directory for sensitive AI files"""
        print(f"🔍 Scanning {directory} for AI trade secret exposure risks...")
        
        risk_count = 0
        
        for root, dirs, files in os.walk(directory):
            # Skip common ignore directories
            dirs[:] = [d for d in dirs if d not in ['.git', '__pycache__', 'node_modules', '.venv']]
            
            for file in files:
                filepath = os.path.join(root, file)
                file_ext = Path(file).suffix.lower()
                
                # Check if file type is potentially sensitive
                if any(Path(file).match(pattern) for pattern in self.sensitive_file_patterns):
                    risks = self.scan_file(filepath)
                    
                    if risks:
                        risk_count += 1
                        rel_path = os.path.relpath(filepath, directory)
                        
                        self.results['high_risk_files'].append({
                            'file': rel_path,
                            'risks': risks,
                            'risk_level': len(risks)
                        })
                        
                        print(f"⚠️  {rel_path} - {len(risks)} risk categories")
        
        # Generate summary
        for file_data in self.results['high_risk_files']:
            for category in file_data['risks']:
                self.results['risk_summary'][category] = \
                    self.results['risk_summary'].get(category, 0) + 1
        
        # Generate recommendations
        self._generate_recommendations()
        
        print(f"\n📊 Scan complete: {risk_count} files with potential AI trade secret exposure")
        return self.results

    def _generate_recommendations(self):
        """Generate security recommendations based on findings"""
        recommendations = []
        
        if self.results['risk_summary']:
            recommendations.append("🔒 Implement access controls for files containing AI infrastructure details")
            recommendations.append("📝 Review and classify all AI-related documentation")
            recommendations.append("👥 Conduct background checks for employees accessing AI trade secrets")
            recommendations.append("🔍 Enable file access monitoring and audit trails")
            recommendations.append("📧 Implement data loss prevention (DLP) for email and cloud uploads")
        
        if 'tensor_processing' in self.results['risk_summary']:
            recommendations.append("⚡ Extra protection needed for TPU/custom chip information")
            
        if 'orchestration_software' in self.results['risk_summary']:
            recommendations.append("🏗️ Secure distributed training and orchestration documentation")
            
        if len(self.results['high_risk_files']) > 10:
            recommendations.append("🚨 High number of sensitive files - consider centralized secure storage")
        
        self.results['recommendations'] = recommendations

    def generate_report(self, output_file=None):
        """Generate a security report"""
        if output_file is None:
            output_file = f"ai_security_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        
        with open(output_file, 'w') as f:
            json.dump(self.results, f, indent=2)
        
        print(f"\n📋 Security report saved to: {output_file}")
        
        # Print summary to console
        print("\n" + "="*60)
        print("🛡️  AI TRADE SECRET SECURITY SCAN REPORT")
        print("="*60)
        
        print(f"\n📅 Scan Date: {self.results['scan_time']}")
        print(f"📁 High-risk files found: {len(self.results['high_risk_files'])}")
        
        if self.results['risk_summary']:
            print(f"\n🎯 Risk Categories Detected:")
            for category, count in sorted(self.results['risk_summary'].items()):
                print(f"   • {category.replace('_', ' ').title()}: {count} files")
        
        if self.results['recommendations']:
            print(f"\n💡 Security Recommendations:")
            for rec in self.results['recommendations']:
                print(f"   {rec}")
        
        if self.results['high_risk_files']:
            print(f"\n🚨 Top Risk Files:")
            sorted_files = sorted(self.results['high_risk_files'], 
                                key=lambda x: x['risk_level'], reverse=True)
            for file_info in sorted_files[:5]:
                print(f"   • {file_info['file']} (Risk level: {file_info['risk_level']})")
        
        print(f"\n📋 Full report: {output_file}")
        return output_file


def main():
    parser = argparse.ArgumentParser(description='AI Trade Secret Security Scanner')
    parser.add_argument('directory', nargs='?', default='.', 
                       help='Directory to scan (default: current directory)')
    parser.add_argument('--output', '-o', 
                       help='Output file for detailed report')
    parser.add_argument('--demo', action='store_true',
                       help='Run demo scan with sample data')
    
    args = parser.parse_args()
    
    scanner = AISecurityScanner()
    
    if args.demo:
        print("🧪 Running demo mode with simulated AI infrastructure files...")
        # Create some demo files for testing
        demo_files = {
            'tpu_config.yaml': 'TPU cluster configuration\nchip architecture details\ntensor processing unit specs',
            'training_setup.py': 'distributed training config\nworkload orchestrator\nAI supercomputer setup',
            'smartnic_docs.md': 'SmartNIC technology overview\nnetwork interface card specs\nhigh speed networking'
        }
        
        demo_dir = 'demo_scan'
        os.makedirs(demo_dir, exist_ok=True)
        
        for filename, content in demo_files.items():
            with open(os.path.join(demo_dir, filename), 'w') as f:
                f.write(content)
        
        results = scanner.scan_directory(demo_dir)
        scanner.generate_report(args.output)
        
        # Cleanup demo files
        for filename in demo_files:
            os.remove(os.path.join(demo_dir, filename))
        os.rmdir(demo_dir)
        
    else:
        if not os.path.exists(args.directory):
            print(f"❌ Directory not found: {args.directory}")
            return
        
        results = scanner.scan_directory(args.directory)
        scanner.generate_report(args.output)


if __name__ == "__main__":
    main()