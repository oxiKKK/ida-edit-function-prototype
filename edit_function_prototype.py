import os

import ida_idaapi
import ida_kernwin

ida_idaapi.require("edit_function_prototype.core")

import edit_function_prototype.core as core


dirpath = os.path.dirname(os.path.abspath(__file__))
script_dir = os.path.join(dirpath, "edit_function_prototype")
if not os.path.isdir(script_dir):
    script_dir = os.path.join(dirpath, "..", "edit_function_prototype")

ACTION_NAME = "ox:edit_function_prototype"


def _should_override_settype():
    widget = ida_kernwin.get_current_widget()
    if widget is None:
        return False

    widget_type = ida_kernwin.get_widget_type(widget)
    if widget_type == ida_kernwin.BWN_DISASM:
        funcea = core._get_current_function_ea()
        return funcea != ida_idaapi.BADADDR and core.idc.here() == funcea

    if widget_type == ida_kernwin.BWN_PSEUDOCODE and core.ida_hexrays is not None:
        vu = core.ida_hexrays.get_widget_vdui(widget)
        if vu is None:
            return False
        vu.get_current_item(core.ida_hexrays.USE_KEYBOARD)
        return vu.item.citype == core.ida_hexrays.VDI_FUNC

    return False


def _should_offer_context_action(widget, ctx=None):
    widget_type = ida_kernwin.get_widget_type(widget)
    if widget_type == ida_kernwin.BWN_DISASM:
        cur_ea = ctx.cur_ea if ctx is not None else core.idc.here()
        return core._get_current_function_ea(cur_ea) != ida_idaapi.BADADDR

    if widget_type == ida_kernwin.BWN_PSEUDOCODE and core.ida_hexrays is not None:
        vu = core.ida_hexrays.get_widget_vdui(widget)
        if vu is None:
            return False
        vu.get_current_item(core.ida_hexrays.USE_KEYBOARD)
        return vu.item.citype == core.ida_hexrays.VDI_FUNC

    return False



class edit_function_prototype_action_t(ida_kernwin.action_handler_t):
    def activate(self, ctx):
        return 1 if core.edit_function_prototype(ctx.cur_ea) else 0

    def update(self, ctx):
        if core._get_current_function_ea(ctx.cur_ea) == ida_idaapi.BADADDR:
            return ida_kernwin.AST_DISABLE_FOR_WIDGET
        return ida_kernwin.AST_ENABLE_FOR_WIDGET


class settype_override_hooks_t(ida_kernwin.UI_Hooks):
    def preprocess_action(self, action_name):
        if action_name != "SetType" or not _should_override_settype():
            return 0
        core.edit_function_prototype()
        return 1

    def finish_populating_widget_popup(self, widget, popup_handle, ctx=None):
        if _should_offer_context_action(widget, ctx):
            ida_kernwin.attach_action_to_popup(widget, popup_handle, ACTION_NAME, None)


class edit_function_prototype_plugin_t(ida_idaapi.plugin_t):
    flags = 0
    comment = "Edit a function prototype and symbol name together"
    help = "Press Y inside a function to edit the full prototype and rename it"
    wanted_name = core.ACTION_LABEL
    wanted_hotkey = ""

    def __init__(self):
        self._hooks = None
        self._icon_id = -1

    def init(self):
        icon_file = os.path.join(script_dir, "icon.jpg")
        if icon_file is not None:
            icon_data = open(icon_file, "rb").read()
            self._icon_id = ida_kernwin.load_custom_icon(data=icon_data, format="jpg")
        else:
            print("Failed to load icon file %s" % icon_file)

        ida_kernwin.unregister_action(ACTION_NAME)
        if not ida_kernwin.register_action(
            ida_kernwin.action_desc_t(
                ACTION_NAME,
                core.ACTION_LABEL,
                edit_function_prototype_action_t(),
                None,
                "Edit a function prototype and symbol name together",
                self._icon_id,
            )
        ):
            print("Failed to register action %s" % ACTION_NAME)
            if self._icon_id != -1:
                ida_kernwin.free_custom_icon(self._icon_id)
                self._icon_id = -1
            return ida_idaapi.PLUGIN_SKIP

        self._hooks = settype_override_hooks_t()
        self._hooks.hook()
        return ida_idaapi.PLUGIN_KEEP

    def run(self, arg):
        core.edit_function_prototype()

    def term(self):
        if self._hooks is not None:
            self._hooks.unhook()
            self._hooks = None
        ida_kernwin.unregister_action(ACTION_NAME)
        if self._icon_id != -1:
            ida_kernwin.free_custom_icon(self._icon_id)
            self._icon_id = -1


def PLUGIN_ENTRY():
    return edit_function_prototype_plugin_t()


# For local testing without needing to reload the plugin in IDA.
if __name__ == "__main__":
    plugin = edit_function_prototype_plugin_t()
    plugin.init()
    plugin.run(0)
