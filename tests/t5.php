<?php
$id = $_GET['id'] ?? '';
system("echo "       . escapeshellarg($id));            // bare     -> adequate   -> silent
system("sh -c 'echo " . escapeshellarg($id) . "'");     // nested   -> inadequate -> warn
system("echo "       . escapeshellcmd($id));            // cmd-esc  -> never safe  -> warn
system("echo "       . $id);                            // raw      -> inadequate -> warn
echo "\ndone\n";
