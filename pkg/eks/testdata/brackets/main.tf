# Valid HCL in which brackets, quotes and templates nest or stand alone in text.
locals {
  a = "x ${upper("y ${{ k = [1, 2] }.k[0]} }")} ] ) %{if true}yes%{else}no%{endif}"
  b = [for k, v in { a = (1) } : "${k}-$${v}-%%{v}" if v != 2]
  c = <<-EOT
    } ] ) " ${local.a} %{for x in local.b~} ${x} %{endfor~}
  EOT
  d = <<EOT
EOT
  e = local.b[*][0] /* ] */ # }
}
