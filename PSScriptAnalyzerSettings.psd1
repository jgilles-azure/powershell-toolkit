@{
    Severity     = @('Error', 'Warning')

    # These are interactive console tools. Write-Host is intentional for the
    # colored summaries; structured results still go to the pipeline.
    ExcludeRules = @(
        'PSAvoidUsingWriteHost'
    )
}
