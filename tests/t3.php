<?php
$id = $_GET['id'] ?? '';
var_dump(is_tainted($id));
var_dump(is_tainted(addslashes($id)));
