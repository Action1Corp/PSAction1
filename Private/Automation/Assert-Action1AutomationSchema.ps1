# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Assert-Action1AutomationSchema {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowNull()]
        [AllowEmptyString()]
        [AllowEmptyCollection()]
        [object]$InputObject,

        [Parameter(Mandatory = $true)]
        [ValidateSet('Configuration', 'Schedule', 'Action', 'Filter')]
        [string]$SchemaName
    )

    # This helper implements only the type/required keywords used by FieldTypes.json.
    # Operation, nonempty values, and fixed choices remain in the four Test helpers.
    $path = Join-Path $Script:ModuleRoot 'Private\Templates\Automation\FieldTypes.json'
    $schemas = Get-Content -LiteralPath $path -Raw -Encoding UTF8 -ErrorAction Stop |
        ConvertFrom-Json -ErrorAction Stop
    $integerTypes = @([sbyte], [byte], [int16], [uint16], [int32], [uint32], [int64], [uint64])
    $assertType = {
        param($value, $schema, [string]$fieldPath)

        if ($schema.'$ref') {
            $definitionName = $schema.'$ref'.Substring('#/definitions/'.Length)
            $schema = $schemas.definitions.$definitionName
        }
        $validType = $false
        switch ($schema.type) {
            'string' { $validType = $value -is [string] }
            'integer' {
                $validType = $null -ne $value -and $value.GetType() -in $integerTypes
            }
            'array' { $validType = $value -is [array] }
            'object' {
                $validType = $value -is [System.Collections.IDictionary] -or
                    $value -is [System.Management.Automation.PSCustomObject]
            }
            default { throw "Unsupported Automation field type '$($schema.type)'." }
        }
        if (-not $validType) {
            throw "$fieldPath must have JSON type $($schema.type)."
        }
        if ($schema.type -eq 'array' -and $null -ne $schema.items) {
            for ($index = 0; $index -lt $value.Count; $index++) {
                & $assertType $value[$index] $schema.items "$fieldPath[$index]"
            }
        }
        elseif ($schema.type -eq 'object') {
            $valueObject = [pscustomobject]$value
            foreach ($requiredName in $schema.required) {
                if ($valueObject.PSObject.Properties.Name -notcontains $requiredName) {
                    throw "$fieldPath requires $requiredName."
                }
            }
            foreach ($property in $valueObject.PSObject.Properties) {
                $propertySchema = $null
                if ($null -ne $schema.properties) {
                    $propertySchema = $schema.properties.PSObject.Properties[$property.Name]
                }
                if ($null -ne $propertySchema) {
                    & $assertType $property.Value $propertySchema.Value "$fieldPath.$($property.Name)"
                }
                elseif ($null -ne $schema.additionalProperties) {
                    & $assertType $property.Value $schema.additionalProperties "$fieldPath.$($property.Name)"
                }
            }
        }
    }

    & $assertType $InputObject $schemas.definitions.$SchemaName $SchemaName
}
