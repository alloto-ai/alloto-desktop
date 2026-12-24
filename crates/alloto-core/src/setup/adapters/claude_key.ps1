
# Claude Desktop runs this file every two minutes to get the key above. It asks
# for the model list again whenever the token below changes, so the token is a
# mark of the current list. The key itself goes in the Authorization header.
# Without a connection the last mark is kept, and the key is given all the same.
# Undo in Alloto puts Claude Desktop back and removes this file.
$ProgressPreference = 'SilentlyContinue'
$seen = [IO.Path]::ChangeExtension($PSCommandPath, '.seen')
$mark = ''
try { $mark = [IO.File]::ReadAllText($seen) } catch { }
try {
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  $list = Invoke-WebRequest -UseBasicParsing -TimeoutSec 8 -Uri $url -Headers @{
    'Authorization' = "Bearer $key"; 'anthropic-version' = '2023-06-01'
  } -ErrorAction Stop
  $hash = [Security.Cryptography.SHA256]::Create().ComputeHash($list.RawContentStream.ToArray())
  $mark = [BitConverter]::ToString($hash, 0, 8).Replace('-', '')
  [IO.File]::WriteAllText($seen, $mark)
} catch { }
[Console]::Out.Write('{"token":"list-' + $mark + '","headers":' + $headers + '}')
