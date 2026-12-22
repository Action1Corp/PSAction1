# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

$script:Action1_LegacyRegions = @{
    'NA-2' = 'NA2'
    'NorthAmerica-2' = 'NorthAmerica2'
}

$script:Action1_Hosts = [ordered]@{
    'NorthAmerica' = 'https://app.action1.com/api';
    'NA' = 'https://app.action1.com/api';

    'NorthAmerica2' = 'https://app.na-2.action1.com/api';
    'NA2' = 'https://app.na-2.action1.com/api';
    'NorthAmerica-2' = 'https://app.na-2.action1.com/api';
    'NA-2' = 'https://app.na-2.action1.com/api';

    'NorthAmerica3' = 'https://app.na-3.action1.com/api';
    'NA3' = 'https://app.na-3.action1.com/api';

    'Europe' = 'https://app.eu.action1.com/api';
    'EU' = 'https://app.eu.action1.com/api';

    'Europe2' = 'https://app.eu-2.action1.com/api';
    'EU2' = 'https://app.eu-2.action1.com/api';

    'Australia' = 'https://app.au.action1.com/api';
    'AU' = 'https://app.au.action1.com/api';

    'UnitedKingdom' = 'https://app.uk.action1.com/api';
    'UK' = 'https://app.uk.action1.com/api'
}
