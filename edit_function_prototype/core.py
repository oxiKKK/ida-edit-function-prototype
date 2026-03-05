"""
Core implementation for editing a function prototype and symbol name.
"""

import ida_funcs
import ida_idaapi
import ida_kernwin
import ida_name
import ida_typeinf
import idc

try:
    import ida_hexrays
except ImportError:
    ida_hexrays = None


ACTION_LABEL = "Edit Function Prototype"


class prototype_form_t(ida_kernwin.Form):
    def __init__(self, prototype_text):
        F = ida_kernwin.Form
        F.__init__(
            self,
            r"""BUTTON YES* Apply
BUTTON CANCEL Cancel
Edit Function Prototype

Edit the full C prototype, including the function name.

<Prototype:{prototype}>
""",
            {
                "prototype": F.MultiLineTextControl(text=prototype_text),
            },
        )


def _get_current_function_ea(ea=None):
    if ea is None and ida_hexrays is not None:
        widget = ida_kernwin.get_current_widget()
        if widget is not None and ida_kernwin.get_widget_type(widget) == ida_kernwin.BWN_PSEUDOCODE:
            vu = ida_hexrays.get_widget_vdui(widget)
            if vu is not None:
                vu.get_current_item(ida_hexrays.USE_KEYBOARD)
                if vu.item.citype == ida_hexrays.VDI_FUNC and vu.cfunc is not None:
                    return vu.cfunc.entry_ea

    if ea is None:
        ea = idc.here()
    pfn = ida_funcs.get_func(ea)
    if pfn is None:
        return ida_idaapi.BADADDR
    return pfn.start_ea


def _get_current_prototype(funcea):
    prototype = ida_typeinf.print_type(
        funcea,
        ida_typeinf.PRTYPE_1LINE | ida_typeinf.PRTYPE_SEMI,
    )
    if prototype:
        return prototype.strip()

    name = ida_funcs.get_func_name(funcea) or "sub_%X" % funcea
    return "void %s(void);" % name


def _show_prototype_editor(initial_prototype):
    form = prototype_form_t(initial_prototype)
    form, _ = form.Compile()
    try:
        ok = form.Execute()
        if ok != 1:
            return None
        return form.prototype.text.strip()
    finally:
        form.Free()


def _apply_prototype_and_name(funcea, prototype_text):
    parsed = idc.parse_decl(prototype_text, idc.PT_SIL)
    if parsed is None:
        return False, "Failed to parse prototype."

    new_name = parsed[0]
    if not new_name:
        return False, "The prototype must include a function name."

    old_name = ida_funcs.get_func_name(funcea)
    rename_changed = new_name != old_name
    rename_flags = ida_name.SN_CHECK | ida_name.SN_NOWARN | ida_name.SN_NON_AUTO

    if rename_changed and not ida_name.set_name(funcea, new_name, rename_flags):
        return False, "Failed to rename function to '%s'." % new_name

    if idc.apply_type(funcea, parsed, idc.TINFO_DEFINITE):
        return True, None

    if rename_changed:
        ida_name.set_name(funcea, old_name, rename_flags)
    return False, "Failed to apply the function prototype."


def edit_function_prototype(funcea=None):
    funcea = _get_current_function_ea(funcea)
    if funcea == ida_idaapi.BADADDR:
        ida_kernwin.warning("The cursor is not inside a function.")
        return False

    prototype_text = _get_current_prototype(funcea)
    while True:
        edited_prototype = _show_prototype_editor(prototype_text)
        if edited_prototype is None:
            return False

        ok, error = _apply_prototype_and_name(funcea, edited_prototype)
        if ok:
            return True

        ida_kernwin.warning(error)
        prototype_text = edited_prototype


def main():
    return edit_function_prototype()

