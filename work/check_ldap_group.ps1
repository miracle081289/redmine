param(
  [string]$Server,
  [string]$Port,
  [string]$BaseDn,
  [string]$LoginAttribute,
  [string]$LoginValue,
  [string]$ShortLogin,
  [string]$Password,
  [string]$RequiredGroup,
  [string[]]$BindCandidates
)

function Escape-LdapFilter([string]$Value) {
  $Value = $Value.Replace('\', '\5c')
  $Value = $Value.Replace('*', '\2a')
  $Value = $Value.Replace('(', '\28')
  $Value = $Value.Replace(')', '\29')
  $Value = $Value.Replace([string][char]0, '\00')
  return $Value
}

function Has-GroupMembership($Entry, [string]$UserDn, [string]$GroupName) {
  $safeGroup = Escape-LdapFilter $GroupName
  $safeUserDn = Escape-LdapFilter $UserDn
  $searcher = New-Object DirectoryServices.DirectorySearcher($Entry)
  $searcher.Filter = "(&(objectClass=group)(|(cn=$safeGroup)(sAMAccountName=$safeGroup))(member:1.2.840.113556.1.4.1941:=$safeUserDn))"
  $searcher.PropertiesToLoad.Add("cn") > $null
  return $null -ne $searcher.FindOne()
}

try {
  $ldapPath = "LDAP://$Server`:$Port/$BaseDn"
  $lastError = ""

  foreach ($bindUser in $BindCandidates) {
    try {
      $entry = New-Object DirectoryServices.DirectoryEntry($ldapPath, $bindUser, $Password)
      $null = $entry.NativeObject

      $safeLogin = Escape-LdapFilter $LoginValue
      $safeShort = Escape-LdapFilter $ShortLogin
      $searcher = New-Object DirectoryServices.DirectorySearcher($entry)
      $searcher.Filter = "(&(objectClass=user)(|($LoginAttribute=$safeLogin)($LoginAttribute=$safeShort)(sAMAccountName=$safeShort)(userPrincipalName=$safeLogin)))"
      $searcher.PropertiesToLoad.Add("distinguishedName") > $null
      $searcher.PropertiesToLoad.Add("displayName") > $null
      $searcher.PropertiesToLoad.Add("memberOf") > $null
      $user = $searcher.FindOne()

      if ($null -eq $user) {
        throw "User accepted by Redmine, but not found in LDAP by $LoginAttribute=$LoginValue."
      }

      $userDn = [string]$user.Properties["distinguishedname"][0]
      $memberOf = @($user.Properties["memberof"] | ForEach-Object { [string]$_ })
      $directMatch = $memberOf | Where-Object { $_ -match "(?i)(^|,)CN=$([regex]::Escape($RequiredGroup))(,|$)" }
      $nestedMatch = Has-GroupMembership $entry $userDn $RequiredGroup

      if (-not $directMatch -and -not $nestedMatch) {
        $groupsText = if ($memberOf.Count) { ($memberOf -join "; ") } else { "memberOf is empty" }
        throw "Access denied: user is not a member of LDAP group $RequiredGroup. $groupsText"
      }

      $displayName = [string]$user.Properties["displayname"][0]
      @{ ok = $true; bindUser = $bindUser; displayName = $displayName } | ConvertTo-Json -Compress
      exit 0
    } catch {
      $lastError = $_.Exception.Message
    }
  }

  throw $lastError
} catch {
  @{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress
}
