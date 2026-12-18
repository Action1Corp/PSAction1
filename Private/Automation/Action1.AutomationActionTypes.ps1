# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

$commonActionParameters = @('DisplaySummary', 'RebootOptions')
$updateActionParameters = $commonActionParameters + @(
    'Scope', 'Filters', 'ExcludedUpdates', 'RequireUpdateApproval',
    'AutomaticApproveUpdates', 'AutomaticInstallDelayDays'
)
$Script:Action1_AutomationActionTypes = @{
    DeploySoftware = @{
        TemplateId = 'deploy_package'
        TemplateName = 'DeployPackage'
        RequiredParameters = @('Packages')
        AllowedParameters = $commonActionParameters + @('Packages')
    }
    DeployUpdate = @{
        TemplateId = 'deploy_update'
        TemplateName = 'DeployUpdate'
        RequiredParameters = @('Scope')
        AllowedParameters = $updateActionParameters
    }
    RunScript = @{
        TemplateId = 'run_script'
        TemplateName = 'RunScript'
        RequiredParameters = @()
        AllowedParameters = $commonActionParameters + @(
            'ScriptId', 'ScriptText', 'ScriptFileName', 'ScriptLanguage', 'Platform',
            'ScriptParameters', 'ConditionScriptText', 'ConditionScriptFileName',
            'ConditionScriptLanguage', 'RebootExitCodes'
        )
    }
    Reboot = @{
        TemplateId = 'reboot'
        TemplateName = 'Reboot'
        RequiredParameters = @('RebootOptions')
        AllowedParameters = $commonActionParameters
    }
    UninstallSoftware = @{
        TemplateId = 'uninstall_program'
        TemplateName = 'UninstallSoftware'
        RequiredParameters = @('Packages')
        AllowedParameters = $commonActionParameters + @('Packages')
    }
    UpdateRing = @{
        TemplateId = 'update_ring'
        TemplateName = 'UpdateRing'
        RequiredParameters = @('Scope')
        AllowedParameters = $updateActionParameters
    }
}

$Script:Action1_AutomationActionParameterMap = [ordered]@{
    DisplaySummary            = 'display_summary'
    Packages                  = 'packages'
    Scope                     = 'scope'
    Filters                   = 'filters'
    ExcludedUpdates           = 'excluded_updates'
    RequireUpdateApproval     = 'require_update_approval'
    AutomaticApproveUpdates   = 'automatic_approve_updates'
    AutomaticInstallDelayDays = 'automatic_install_delay_days'
    ScriptId                  = 'run_script_id'
    ScriptText                = 'run_script_text'
    ScriptFileName            = 'run_script_file_name'
    ScriptLanguage            = 'run_script_language'
    Platform                  = 'platform'
    ScriptParameters          = 'run_script_params'
    ConditionScriptText       = 'condition_script_text'
    ConditionScriptFileName   = 'condition_script_file_name'
    ConditionScriptLanguage   = 'condition_script_language'
    RebootExitCodes           = 'reboot_exit_codes'
    RebootOptions             = 'reboot_options'
}
