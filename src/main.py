"""
Main entry point for Guardian Agent
CLI commands: discover, scan, monitor, help
"""

import sys
import os
import argparse
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.discovery import DiscoveryEngine
from src.database import Database
from src.ui import GuardianUI

class GuardianCLI:
    def __init__(self):
        self.discovery = DiscoveryEngine()
        self.db = Database()
        self.ui = GuardianUI()
        
    def command_discover(self):
        """Discover running AI models"""
        self.ui.show_discover_animation()
        
        # Discover models
        models = self.discovery.discover_running_models()
        
        # Display results
        self.ui.display_models(models)
        
        # If models found, prompt for permission scan
        if models:
            print()
            console.print("[dim]Would you like to scan permissions for these models? (y/n)[/dim]")
            choice = input("> ").lower()
            if choice == 'y':
                self.command_scan()
    
    def command_scan(self, model_name: str = None):
        """Scan permissions for a model"""
        models = self.db.get_all_models()
        
        if not models:
            console.print("[red]No models found. Run 'guardian discover' first.[/red]")
            return
        
        if model_name:
            # Scan specific model
            target = next((m for m in models if m['model_name'].lower() == model_name.lower()), None)
            if not target:
                console.print(f"[red]Model '{model_name}' not found[/red]")
                return
            
            # Get permissions
            permissions = self.db.get_permissions_for_model(target['id'])
            self.ui.display_model_permissions(target['model_name'], permissions)
        else:
            # Scan all models
            for model in models:
                permissions = self.db.get_permissions_for_model(model['id'])
                self.ui.display_model_permissions(model['model_name'], permissions)
                print("\n" + "="*60 + "\n")
    
    def command_monitor(self):
        """Start continuous monitoring"""
        console.print("[bold green]🛡️ Guardian Agent Monitoring Started[/bold green]")
        console.print("[dim]Press Ctrl+C to stop[/dim]")
        
        try:
            while True:
                import time
                # Discover models periodically
                models = self.discovery.discover_running_models()
                
                # Check for suspicious activities
                for model in models:
                    # Simulate permission checks
                    permissions = self.discovery.scan_permissions_for_model(
                        model['id'], 
                        model
                    )
                    
                    # Check if any unauthorized
                    unauthorized = [p for p in permissions if not p.get('is_authorized', False)]
                    if unauthorized:
                        # Get from database
                        model_perms = self.db.get_permissions_for_model(model['id'])
                        risky = [p for p in model_perms if not p.get('is_authorized', False)]
                        
                        if risky:
                            console.print(f"[red]🚨 ALERT: {model['model_name']} has unauthorized permissions![/red]")
                            console.print(f"[dim]Actions: {', '.join([p['action'] for p in risky])}[/dim]")
                            console.print()
                
                time.sleep(10)  # Scan every 10 seconds
                
        except KeyboardInterrupt:
            console.print("\n[yellow]Monitoring stopped[/yellow]")
    
    def run(self):
        """Parse arguments and run command"""
        parser = argparse.ArgumentParser(
            description="🛡️ Guardian Agent - AI Security Monitor",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog="""
Examples:
  guardian discover    - Find all running AI models
  guardian scan        - Scan permissions for all models
  guardian scan --model gpt-4  - Scan specific model
  guardian monitor     - Start continuous monitoring
            """
        )
        
        parser.add_argument(
            'command',
            choices=['discover', 'scan', 'monitor', 'help'],
            help='Command to execute'
        )
        
        parser.add_argument(
            '--model',
            type=str,
            help='Specific model name to scan'
        )
        
        args = parser.parse_args()
        
        # Show welcome first time
        if not Path.home() / '.guardian_agent' / '.setup_done':
            self.ui.show_welcome()
            Path.home() / '.guardian_agent' / '.setup_done'
        
        # Route commands
        if args.command == 'discover':
            self.command_discover()
        elif args.command == 'scan':
            self.command_scan(args.model)
        elif args.command == 'monitor':
            self.command_monitor()
        elif args.command == 'help':
            self.ui.show_welcome()

if __name__ == "__main__":
    # Need to import console for the script
    from rich.console import Console
    console = Console()
    
    cli = GuardianCLI()
    cli.run()