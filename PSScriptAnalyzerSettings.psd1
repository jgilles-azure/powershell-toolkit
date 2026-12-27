# Copyright (c) 2026 Jeff Jean Gilles. MIT License. https://github.com/jgilles-azure/powershell-toolkit

@{
    Severity     = @('Error', 'Warning')

    # These are interactive console tools. Write-Host is intentional for the
    # colored summaries; structured results still go to the pipeline.
    ExcludeRules = @(
        'PSAvoidUsingWriteHost'
    )
}
