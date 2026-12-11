# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Test-Action1ObjectId {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$ObjectId,

        [ValidateNotNullOrEmpty()]
        [string]$ParameterName = 'ObjectId'
    )

    # Only unreserved URI characters may form an ID. Reject percent encoding as
    # well as literal separators so decoding cannot introduce another route.
    # The negative lookahead rejects '.' and '..' as complete path segments.
    if ($ObjectId -notmatch '\A(?!\.{1,2}\z)[A-Za-z0-9._~-]+\z') {
        throw (
            "$ParameterName must be a single object ID containing only ASCII " +
            "letters, digits, hyphens, underscores, periods, or tildes. " +
            "The values '.' and '..', URLs, paths, and percent-encoded values " +
            'are not allowed.'
        )
    }

    $true
}
